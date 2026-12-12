'use strict';
'require view';
'require form';
'require uci';
'require fs';
'require rpc';

var callStatus = rpc.declare({ object: 'luci.npu_policy', method: 'getStatus' });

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
		var marksInfo = status.ppe_status_available
			? _('当前 PPe-first mark：%s（FE IFC %s；已绑定=%s，候选=%s，冲突=%s，回退=%s）')
				.format(status.policy_active_marks || _('无'),
					status.ifc_enabled ? _('开启（冲突）') : _('关闭'),
					status.policy_bound || 0, status.policy_candidates || 0,
					status.policy_collisions || 0, status.policy_fallback || 0)
			: _('PPe-first 内核状态不可用，当前使用 Linux ip-rule 回退。');
		var m = new form.Map('npu_policy', _('策略路由'),
			_('由精确的 32 位防火墙 mark 选择路由表；PPe-first 模式最多支持 8 条。') + ' ' + marksInfo);
		var s = m.section(form.GridSection, 'policy_route', _('策略路由'),
			_('列表只展示名称；网关、出口设备、mark 和路由表位于详情弹窗。'));
		s.anonymous = false;
		s.addremove = true;
		s.addbtntitle = _('添加策略路由');
		s.delbtntitle = _('删除策略路由');
		s.renderRowActions = function(section_id) {
			return this.super('renderRowActions', [ section_id, _('详情') ]);
		};

		var o = s.option(form.Value, 'name', _('名称'));
		o.rmempty = false;

		o = s.option(form.Value, 'gateway', _('网关地址'));
		o.modalonly = true;
		o.datatype = 'ip4addr';
		o.placeholder = '192.168.99.254';
		o.rmempty = false;

		o = s.option(form.Value, 'device', _('出口设备'), _('可选：例如 br-lan。留空时只走 nftables/Linux 回退。'));
		o.modalonly = true;
		o.datatype = 'network';
		o.placeholder = 'br-lan';

		o = s.option(form.Value, 'mark', _('防火墙 mark'), _('非零的 32 位十六进制 mark；每条策略路由必须唯一。'));
		o.modalonly = true;
		o.datatype = 'hexint';
		o.placeholder = '0x100';
		o.rmempty = false;

		o = s.option(form.Value, 'table', _('路由表编号'));
		o.modalonly = true;
		o.datatype = 'range(1,2147483647)';
		o.placeholder = '100';
		o.rmempty = false;

		reloadPolicy(m);
		return m.render();
	}
});
