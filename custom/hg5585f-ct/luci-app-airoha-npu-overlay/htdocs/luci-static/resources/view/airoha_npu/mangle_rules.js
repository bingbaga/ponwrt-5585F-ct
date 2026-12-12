'use strict';
'require view';
'require form';
'require uci';
'require fs';
'require rpc';

var callStatus = rpc.declare({ object: 'luci.npu_policy', method: 'getStatus' });

function sectionChoices(type, includeAny) {
	var choices = {};
	if (includeAny)
		choices[''] = _('任意');
	uci.sections('npu_policy', type).forEach(function(sec) {
		choices[sec['.name']] = uci.get('npu_policy', sec['.name'], 'name') || sec['.name'];
	});
	return choices;
}

function reloadPolicy(map) {
	var save = map.save.bind(map);
	map.save = function(cb, silent) {
		return save(cb, silent).then(function() {
			return fs.exec('/etc/init.d/npu-policy', [ 'reload' ]);
		}).then(function(res) {
			if (res && res.code)
				throw new Error((res.stderr || res.stdout || _('策略重载失败')).trim());
		});
	};
}

return view.extend({
	load: function() {
		return Promise.all([ uci.load('npu_policy'), L.resolveDefault(callStatus(), {}) ]);
	},

	render: function(data) {
		var status = data[1] || {};
		var engine = status.engine || uci.get('npu_policy', 'settings', 'engine') || 'ppe';
		var m = new form.Map('npu_policy', _('PPe-first 路由标记规则'),
			_('PPe-first 模式保持 FE IFC 关闭，仅在新流首包由 Linux nftables 判断 CN 等地址列表。直连规则保持 conntrack 与双向 PPe flowtable；策略路由规则会把成熟的 IPv4 TCP/UDP 流自动绑定到单向 PPe FOE。拖拽行可调整规则顺序。'));
		var banner = m.section(form.NamedSection, 'settings', 'settings', _('全局策略引擎'));
		var o = banner.option(form.Flag, 'enabled', _('启用策略服务'));
		o.rmempty = false;

		o = banner.option(form.ListValue, 'engine', _('策略引擎'));
		o.value('ppe', _('PPe 优先（PPe-first，单向 FOE，推荐）'));
		o.value('npu', _('旧版 NPU Core 6 快照（研究模式）'));
		o.default = 'ppe';
		o.rmempty = false;
		o.description = _('推荐选择 PPe 优先：CN 列表不灌入 NPU Core 6，首包在 Linux 判断，后续包由 PPe 硬件转发。');

		o = banner.option(form.Value, 'npu_capture', _('全局 NPU 捕获前缀（已弃用）'),
			_('PPe-first 模式不会下发该前缀；仅旧版 NPU Core 6 研究模式使用。'));
		o.datatype = 'cidr4';
		o.depends('engine', 'npu');

		o = banner.option(form.DummyValue, '_status', _('运行状态'));
		o.rawhtml = false;
		o.cfgvalue = function() {
			if (!status.enabled)
				return _('策略服务已关闭');
			if (engine == 'ppe') {
				if (!status.ppe_status_available)
					return _('PPe-first 不可用：缺少内核 policy_status debugfs，当前使用 Linux 回退');
				if (status.ifc_enabled)
					return _('PPe-first 被阻止：FE IFC 必须关闭（与 NPU 隧道 IFC 冲突），当前使用 Linux 回退');
				if (status.ppe_policy_active)
					return _('PPe-first 已启用（FE IFC 关闭）：mark=%s（%s），候选=%s，已绑定=%s，等待=%s，冲突=%s，过期=%s，回退=%s')
						.format(status.policy_marks || 0, status.policy_active_marks || 'none',
							status.policy_candidates || 0, status.policy_bound || 0,
							status.policy_pending || 0, status.policy_collisions || 0,
							status.policy_stale || 0, status.policy_fallback || 0);
				return _('PPe-first 待命（FE IFC 关闭）：尚无活动 mark，Linux 回退有效');
			}
			if (status.npu_enabled)
				return _('旧版 NPU 已启用：规则 %s/%s，动作 %s，列表 %s，区间 %s；流缓存命中 %s / 未命中 %s')
					.format(status.npu_rule_count || 0, status.rule_count || 0,
						status.action_count || 0, status.list_count || 0,
						status.ranges || 0, status.flow_hits || 0,
						status.flow_misses || 0);
			return _('当前使用 Linux 回退，卸载引擎不可用');
		};

		var s = m.section(form.GridSection, 'rule', _('策略标记规则'),
			_('列表只展示规则名称；拖拽可调整顺序，点击“详情”查看或编辑全部匹配与动作条件。'));
		s.anonymous = false;
		s.addremove = true;
		s.sortable = true;
		s.addbtntitle = _('添加规则');
		s.delbtntitle = _('删除规则');
		s.renderRowActions = function(section_id) {
			return this.super('renderRowActions', [ section_id, _('详情') ]);
		};

		o = s.option(form.Value, 'name', _('规则名称'));
		o.placeholder = _('例如：LAN 到旁路由目标');
		o.rmempty = false;

		s.tab('match', _('匹配条件'), _('设置入接口、源/目标地址列表、协议和端口范围。'));
		s.tab('action', _('路由动作'), _('选择直连或策略路由，并配置 mark、TTL 和卸载行为。'));

		o = s.taboption('match', form.Flag, 'enabled', _('启用规则'));
		o.modalonly = true;
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('match', form.Value, 'ingress', _('入接口'));
		o.modalonly = true;
		o.datatype = 'network';
		o.placeholder = 'br-lan';
		o.rmempty = false;

		o = s.taboption('match', form.ListValue, 'src_list', _('源地址列表'));
		o.modalonly = true;
		Object.assign(o.value, sectionChoices('address_list', true));
		o.validate = function(section_id, value) {
			if (!value && uci.get('npu_policy', section_id, 'src_invert') == '1')
				return _('源地址选择“not in”时必须指定地址列表');
			return true;
		};

		o = s.taboption('match', form.ListValue, 'src_invert', _('源地址匹配'));
		o.modalonly = true;
		o.value('0', _('属于（in）'));
		o.value('1', _('不属于（not in）'));
		o.default = '0';

		o = s.taboption('match', form.ListValue, 'dst_list', _('目标地址列表'));
		o.modalonly = true;
		Object.assign(o.value, sectionChoices('address_list', true));
		o.validate = function(section_id, value) {
			if (!value && uci.get('npu_policy', section_id, 'dst_invert') == '1')
				return _('目标地址选择“not in”时必须指定地址列表');
			return true;
		};

		o = s.taboption('match', form.ListValue, 'dst_invert', _('目标地址匹配'));
		o.modalonly = true;
		o.value('0', _('属于（in）'));
		o.value('1', _('不属于（not in）'));
		o.default = '0';
		o.validate = function(section_id, value) {
			if (value == '1' && !uci.get('npu_policy', section_id, 'src_list'))
				return _('目标 `not in` 规则必须限定来源，请选择源地址列表');
			return true;
		};

		o = s.taboption('match', form.ListValue, 'protocol', _('协议'));
		o.modalonly = true;
		o.value('any', _('任意'));
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');
		o.default = 'any';

		o = s.taboption('match', form.Value, 'dport_min', _('目标端口下限'));
		o.modalonly = true;
		o.datatype = 'range(0,65535)';
		o.default = '0';
		o.depends('protocol', 'tcp');
		o.depends('protocol', 'udp');
		o = s.taboption('match', form.Value, 'dport_max', _('目标端口上限'));
		o.modalonly = true;
		o.datatype = 'range(0,65535)';
		o.default = '65535';
		o.depends('protocol', 'tcp');
		o.depends('protocol', 'udp');

		o = s.taboption('action', form.ListValue, 'action', _('动作'));
		o.modalonly = true;
		o.value('direct', _('直连（正常路由 / 双向 PPe flowtable）'));
		o.value('route', _('策略路由（单向 PPe FOE）'));
		o.default = 'direct';
		o.rmempty = false;

		o = s.taboption('action', form.ListValue, 'route', _('目标策略路由'));
		o.modalonly = true;
		Object.assign(o.value, sectionChoices('policy_route', false));
		o.depends('action', 'route');
		o.rmempty = false;

		o = s.taboption('action', form.Flag, 'dec_ttl', _('为策略路由递减 TTL'),
			_('通常应为策略路由开启：报文经网关转发后 TTL 减 1。直连动作由 Linux 正常处理 TTL，不使用此开关。'));
		o.modalonly = true;
		o.default = '1';
		o.depends('action', 'route');

		o = s.taboption('action', form.DummyValue, '_offload', _('卸载行为'));
		o.modalonly = true;
		o.cfgvalue = function(sid) {
			if (uci.get('npu_policy', sid, 'enabled') == '0')
				return _('已禁用');
			var selectedAction = uci.get('npu_policy', sid, 'action') || 'direct';
			if (selectedAction == 'direct')
				return _('直连：不做 notrack，保持正常路由和双向 PPe flowtable，不上传 Core 6');
			var route = uci.get('npu_policy', sid, 'route');
			if (!route)
				return _('仅回退：未选择策略路由');
			if (!status.ppe_status_available)
				return _('仅回退：PPe-first 状态不可用');
			if (status.ifc_enabled)
				return _('仅回退：FE IFC 必须关闭');
			return _('PPe-first 候选：首包由 Linux 判断，成熟 IPv4 TCP/UDP 流绑定到单向 PPe FOE；冲突或不受支持时回退 Linux');
		};

		reloadPolicy(m);
		return m.render();
	}
});
