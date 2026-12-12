'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require network';
'require rpc';

var callStatus = rpc.declare({ object: 'luci.npu_policy', method: 'getStatus' });
var callReload = rpc.declare({ object: 'luci.npu_policy', method: 'reload' });
var callFlush = rpc.declare({ object: 'luci.npu_policy', method: 'flush' });

var IGNORED_DEVICES = {
	lo: true,
	tunl0: true,
	gre0: true,
	gretap0: true,
	erspan0: true,
	dummy0: true,
	sit0: true,
	ip6tnl0: true,
	omci0: true,
	oam0: true
};

function populateListValue(opt, entries) {
	entries.forEach(function(item) {
		opt.value(item[0], item[1]);
	});
}

function sectionChoiceEntries(type, includeAny, configuredIds, labelFn) {
	var entries = [];
	var seen = {};
	if (includeAny) {
		entries.push([ '', _('任意') ]);
		seen[''] = true;
	}
	uci.sections('npu_policy', type).forEach(function(sec) {
		var id = sec['.name'];
		var label = labelFn ? labelFn(sec) : (sec.name || id);
		entries.push([ id, label ]);
		seen[id] = true;
	});
	(configuredIds || []).forEach(function(id) {
		if (id && !seen[id]) {
			entries.push([ id, _('%s（已删除，请重选）').format(id) ]);
			seen[id] = true;
		}
	});
	return entries;
}

function ingressDeviceEntries(devices, configuredDevices) {
	var seen = {};
	var upList = [];
	var downList = [];
	var entries = [];

	(devices || []).forEach(function(device) {
		var name = device && device.getName();
		if (!name || seen[name])
			return;
		if (IGNORED_DEVICES[name] && configuredDevices.indexOf(name) < 0)
			return;
		seen[name] = true;
		var label = '%s（%s）'.format(name, device.isUp() ? _('已启用') : _('未启用'));
		if (name == 'br-lan')
			entries.unshift([ name, label ]);
		else if (device.isUp())
			upList.push([ name, label ]);
		else
			downList.push([ name, label ]);
	});

	entries = entries.concat(upList, downList);
	(configuredDevices || []).forEach(function(name) {
		if (name && !seen[name]) {
			entries.push([ name, '%s（%s）'.format(name, _('已配置，当前未检测到')) ]);
			seen[name] = true;
		}
	});
	if (!entries.length)
		entries.push([ 'br-lan', 'br-lan' ]);
	return entries;
}

function sectionDisplayName(type, id) {
	if (!id)
		return _('任意');
	return uci.get('npu_policy', id, 'name') || id;
}

function ruleMatchSummary(sid) {
	var ingress = uci.get('npu_policy', sid, 'ingress') || 'br-lan';
	var src = uci.get('npu_policy', sid, 'src_list') || '';
	var srcInv = uci.get('npu_policy', sid, 'src_invert') == '1';
	var dst = uci.get('npu_policy', sid, 'dst_list') || '';
	var dstInv = uci.get('npu_policy', sid, 'dst_invert') == '1';
	var proto = uci.get('npu_policy', sid, 'protocol') || 'any';
	var dmin = uci.get('npu_policy', sid, 'dport_min') || '0';
	var dmax = uci.get('npu_policy', sid, 'dport_max') || '65535';
	var srcText = src ? ((srcInv ? '!' : '') + sectionDisplayName('address_list', src)) : _('任意');
	var dstText = dst ? ((dstInv ? '!' : '') + sectionDisplayName('address_list', dst)) : _('任意');
	var protoText = proto == 'any' ? _('任意协议') : proto.toUpperCase();
	if (proto != 'any' && (dmin != '0' || dmax != '65535'))
		protoText += ':' + dmin + '-' + dmax;
	return '%s · %s → %s · %s'.format(ingress, srcText, dstText, protoText);
}

function ruleActionSummary(sid) {
	var action = uci.get('npu_policy', sid, 'action') || 'direct';
	if (action == 'direct')
		return _('直连（双向 PPe）');
	var routeId = uci.get('npu_policy', sid, 'route') || '';
	if (!routeId)
		return _('策略路由（未选择）');
	var rname = sectionDisplayName('policy_route', routeId);
	var rmark = uci.get('npu_policy', routeId, 'mark') || '';
	return rmark ? _('策略路由 → %s (%s)').format(rname, rmark) : _('策略路由 → %s').format(rname);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('npu_policy'),
			L.resolveDefault(callStatus(), {}),
			L.resolveDefault(network.getDevices(), [])
		]);
	},

	render: function(data) {
		var status = data[1] || {};
		var devices = data[2] || [];
		var engine = uci.get('npu_policy', 'settings', 'engine') || status.engine || 'ppe';
		var rules = uci.sections('npu_policy', 'rule');
		var configuredIngress = [];
		var configuredSrc = [];
		var configuredDst = [];
		var configuredRoutes = [];

		rules.forEach(function(sec) {
			if (sec.ingress && configuredIngress.indexOf(sec.ingress) < 0)
				configuredIngress.push(sec.ingress);
			if (sec.src_list && configuredSrc.indexOf(sec.src_list) < 0)
				configuredSrc.push(sec.src_list);
			if (sec.dst_list && configuredDst.indexOf(sec.dst_list) < 0)
				configuredDst.push(sec.dst_list);
			if (sec.route && configuredRoutes.indexOf(sec.route) < 0)
				configuredRoutes.push(sec.route);
		});

		var m = new form.Map('npu_policy', _('PPe-first 路由标记规则'),
			_('PPe-first 模式保持 FE IFC 关闭，仅在新流首包由 Linux nftables 判断 CN 等地址列表。直连规则保持 conntrack 与双向 PPe flowtable；策略路由规则会把成熟的 IPv4 TCP/UDP 流自动绑定到单向 PPe FOE，并自动放行本机管理与旁路由回源流量以防环路。拖拽行可调整规则顺序。'));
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
			if (status.last_error)
				return _('最近一次应用失败：%s（已保留回退/旧规则）').format(status.last_error);
			if (!status.enabled)
				return _('策略服务已关闭');
			if (engine == 'ppe') {
				if (!status.ppe_status_available)
					return _('PPe-first 不可用：缺少内核 policy_status debugfs，当前使用 Linux 回退');
				if (status.ifc_enabled)
					return _('PPe-first 被阻止：FE IFC 必须关闭（与 NPU 隧道 IFC 冲突），当前使用 Linux 回退');
				if (status.ppe_policy_active)
					return _('PPe-first 已启用（FE IFC 关闭）：启用规则 %s/%s，mark=%s（%s），候选=%s，已绑定=%s，等待=%s，冲突=%s，过期=%s，回退=%s')
						.format(status.enabled_rule_count || 0, status.rule_count || 0,
							status.policy_marks || 0, status.policy_active_marks || 'none',
							status.policy_candidates || 0, status.policy_bound || 0,
							status.policy_pending || 0, status.policy_collisions || 0,
							status.policy_stale || 0, status.policy_fallback || 0);
				return _('PPe-first 待命（FE IFC 关闭）：尚无启用的策略路由 mark（nft=%s）')
					.format(status.nft_active ? _('已加载') : _('未加载'));
			}
			if (status.npu_enabled)
				return _('旧版 NPU 已启用：规则 %s/%s，动作 %s，列表 %s，区间 %s；流缓存命中 %s / 未命中 %s')
					.format(status.npu_rule_count || 0, status.rule_count || 0,
						status.action_count || 0, status.list_count || 0,
						status.ranges || 0, status.flow_hits || 0,
						status.flow_misses || 0);
			return _('当前使用 Linux 回退，卸载引擎不可用');
		};

		o = banner.option(form.Button, '_flush', _('硬件策略流表'),
			_('立即清空内核单向 PPE 策略候选与已绑定硬件 FOE（不影响普通直连流，后续新包自动重新学习）。'));
		o.inputtitle = _('清空 PPE 策略表');
		o.inputstyle = 'reset';
		o.onclick = function() {
			return L.resolveDefault(callFlush(), { ok: false }).then(function(res) {
				if (res && res.ok)
					ui.addNotification(null, E('p', _('已清空 PPE 策略流表。')), 'info');
				else
					ui.addNotification(null, E('p', _('清空失败：%s').format((res && res.message) || _('未知错误'))), 'warning');
			});
		};

		var s = m.section(form.GridSection, 'rule', _('策略标记规则'),
			_('按从上到下顺序首条命中生效；拖拽行可调整顺序，点击“详情”编辑完整条件与动作。'));
		s.anonymous = false;
		s.addremove = true;
		s.sortable = true;
		s.addbtntitle = _('添加规则');
		s.delbtntitle = _('删除规则');
		s.sectiontitle = function(section_id) {
			var display = uci.get('npu_policy', section_id, 'name');
			return (display && display !== section_id) ? '%s (%s)'.format(display, section_id) : section_id;
		};
		s.renderRowActions = function(section_id) {
			return this.super('renderRowActions', [ section_id, _('详情') ]);
		};

		s.tab('match', _('匹配条件'), _('设置入接口、源/目标地址列表、私网保护、协议和端口范围。'));
		s.tab('action', _('路由动作'), _('选择直连或策略路由，并查看 PPe-first 卸载行为。'));

		o = s.taboption('match', form.Flag, 'enabled', _('启用'));
		o.modalonly = false;
		o.editable = true;
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('match', form.Value, 'name', _('备注名称'));
		o.modalonly = true;
		o.placeholder = _('可选，例如：非 CN 流量走旁路由');
		o.rmempty = true;

		o = s.option(form.DummyValue, '_match_summary', _('匹配摘要'));
		o.modalonly = false;
		o.cfgvalue = function(sid) {
			return ruleMatchSummary(sid);
		};
		o.render = function(option_index, section_id, in_table) {
			return in_table ? this.super('render', [ option_index, section_id, in_table ]) : E([]);
		};

		o = s.option(form.DummyValue, '_action_summary', _('动作摘要'));
		o.modalonly = false;
		o.cfgvalue = function(sid) {
			return ruleActionSummary(sid);
		};
		o.render = function(option_index, section_id, in_table) {
			return in_table ? this.super('render', [ option_index, section_id, in_table ]) : E([]);
		};

		o = s.taboption('match', form.ListValue, 'ingress', _('入接口'),
			_('选择报文进入路由器的网络接口（局域网默认 br-lan）。'));
		o.modalonly = true;
		o.default = 'br-lan';
		o.rmempty = false;
		populateListValue(o, ingressDeviceEntries(devices, configuredIngress));

		o = s.taboption('match', form.ListValue, 'src_list', _('源地址列表'));
		o.modalonly = true;
		o.rmempty = true;
		populateListValue(o, sectionChoiceEntries('address_list', true, configuredSrc));
		o.validate = function(section_id, value) {
			var srcInvert = this.section.formvalue(section_id, 'src_invert');
			if (!value && srcInvert == '1')
				return _('源地址选择“不属于（not in）”时必须指定地址列表');
			return true;
		};

		o = s.taboption('match', form.ListValue, 'src_invert', _('源地址匹配'));
		o.modalonly = true;
		o.value('0', _('属于（in）'));
		o.value('1', _('不属于（not in）'));
		o.default = '0';

		o = s.taboption('match', form.ListValue, 'dst_list', _('目标地址列表'));
		o.modalonly = true;
		o.rmempty = true;
		populateListValue(o, sectionChoiceEntries('address_list', true, configuredDst));
		o.validate = function(section_id, value) {
			var dstInvert = this.section.formvalue(section_id, 'dst_invert');
			if (!value && dstInvert == '1')
				return _('目标地址选择“不属于（not in）”时必须指定地址列表');
			return true;
		};

		o = s.taboption('match', form.ListValue, 'dst_invert', _('目标地址匹配'));
		o.modalonly = true;
		o.value('0', _('属于（in）'));
		o.value('1', _('不属于（not in）'));
		o.default = '0';
		o.validate = function(section_id, value) {
			var srcList = this.section.formvalue(section_id, 'src_list');
			var dstList = this.section.formvalue(section_id, 'dst_list');
			if (value == '1' && !dstList)
				return _('目标地址选择“不属于（not in）”时必须指定地址列表');
			if (value == '1' && !srcList)
				return _('目标 `not in` 规则必须限定来源，请选择源地址列表');
			return true;
		};

		o = s.taboption('match', form.Flag, 'bypass_private', _('自动直连私网与保留地址'),
			_('推荐在“不属于 CN 列表”规则中开启：自动跳过 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、100.64.0.0/10 等私网/保留段，防止局域网与管理网段被送往旁路由。'));
		o.modalonly = true;
		o.depends({ action: 'route', dst_invert: '1' });
		o.default = '1';
		o.rmempty = true;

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
		o.validate = function(section_id, value) {
			var proto = this.section.formvalue(section_id, 'protocol');
			if (proto != 'tcp' && proto != 'udp')
				return true;
			var minVal = Number(this.section.formvalue(section_id, 'dport_min') || 0);
			var maxVal = Number(value || 65535);
			if (!isNaN(minVal) && !isNaN(maxVal) && minVal > maxVal)
				return _('目标端口上限不能小于下限');
			return true;
		};

		o = s.taboption('action', form.ListValue, 'action', _('动作'));
		o.modalonly = true;
		o.value('direct', _('直连（正常路由 / 双向 PPe flowtable）'));
		o.value('route', _('策略路由（单向 PPe FOE）'));
		o.default = 'direct';
		o.rmempty = false;

		o = s.taboption('action', form.ListValue, 'route', _('目标策略路由'));
		o.modalonly = true;
		o.depends('action', 'route');
		o.rmempty = false;
		populateListValue(o, sectionChoiceEntries('policy_route', false, configuredRoutes, function(sec) {
			var title = sec.name || sec['.name'];
			var detail = [ sec.gateway, sec.mark ].filter(Boolean).join(' / ');
			return detail ? '%s（%s）'.format(title, detail) : title;
		}));

		if (engine == 'npu') {
			o = s.taboption('action', form.Flag, 'dec_ttl', _('为策略路由递减 TTL'),
				_('仅旧版 NPU Core 6 模式生效；PPe-first 模式下硬件与内核始终自动递减 TTL。'));
			o.modalonly = true;
			o.default = '1';
			o.depends('action', 'route');
		}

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
			return _('PPe-first 候选：首包由 Linux 判断，成熟 IPv4 TCP/UDP 流绑定到单向 PPe FOE（自动递减 TTL、自动绕过本机与网关回源防环）；冲突或不受支持时回退 Linux');
		};

		return m.render();
	},

	handleSaveApply: function(ev, mode) {
		return this.handleSave(ev).then(function() {
			document.addEventListener('uci-applied', function() {
				L.resolveDefault(callReload(), { ok: true }).then(function(res) {
					if (res && res.ok === false) {
						ui.addNotification(null, E('p',
							_('策略重载失败：%s').format(res.message || _('未知错误'))), 'warning');
					}
				});
			}, { once: true });
			ui.changes.apply(mode == '0');
		});
	}
});
