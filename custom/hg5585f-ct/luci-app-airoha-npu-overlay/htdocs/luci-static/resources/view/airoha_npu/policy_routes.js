'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require network';
'require rpc';

var callStatus = rpc.declare({ object: 'luci.npu_policy', method: 'getStatus' });
var callReload = rpc.declare({ object: 'luci.npu_policy', method: 'reload' });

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

function parseMarkValue(raw) {
	var text = (raw || '').trim();
	var num;
	if (/^0[xX][0-9a-fA-F]{1,8}$/.test(text))
		num = parseInt(text, 16);
	else if (/^\d+$/.test(text))
		num = parseInt(text, 10);
	else
		return NaN;
	if (isNaN(num) || num < 1 || num > 0xffffffff)
		return NaN;
	return num;
}

function deviceChoices(devices, configured_devices) {
	var choices = { '': _('自动（内核选路，PPe-first 同样支持卸载）') };
	var upNames = [];
	var downNames = [];
	var i;

	for (i = 0; i < (devices || []).length; i++) {
		var device = devices[i];
		var name = device && device.getName();

		if (!name || choices.hasOwnProperty(name))
			continue;
		if (IGNORED_DEVICES[name] && configured_devices.indexOf(name) < 0)
			continue;

		var label = '%s（%s）'.format(name,
			device.isUp() ? _('已启用') : _('未启用'));
		if (name == 'br-lan')
			choices[name] = label;
		else if (device.isUp())
			upNames.push([ name, label ]);
		else
			downNames.push([ name, label ]);
	}

	upNames.concat(downNames).forEach(function(item) {
		choices[item[0]] = item[1];
	});

	for (i = 0; i < configured_devices.length; i++) {
		var configured = configured_devices[i];

		if (configured && !choices.hasOwnProperty(configured))
			choices[configured] = '%s（%s）'.format(configured,
				_('已配置，当前未检测到'));
	}

	return choices;
}

function findReferencingRules(routeId) {
	return uci.sections('npu_policy', 'rule').filter(function(sec) {
		return sec.action == 'route' && sec.route == routeId;
	}).map(function(sec) {
		return sec.name || sec['.name'];
	});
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
		var configured_devices = [];
		var routes = uci.sections('npu_policy', 'policy_route');
		var i;

		for (i = 0; i < routes.length; i++) {
			var configured = routes[i].device;

			if (configured && configured_devices.indexOf(configured) < 0)
				configured_devices.push(configured);
		}

		var marksInfo = status.ppe_status_available
			? _('当前 PPe-first mark：%s（FE IFC %s；已绑定=%s，候选=%s，冲突=%s，回退=%s）')
				.format(status.policy_active_marks || _('无'),
					status.ifc_enabled ? _('开启（冲突）') : _('关闭'),
					status.policy_bound || 0, status.policy_candidates || 0,
					status.policy_collisions || 0, status.policy_fallback || 0)
			: _('PPe-first 内核状态不可用，当前使用 Linux ip-rule 回退。');
		var m = new form.Map('npu_policy', _('策略路由'),
			_('由精确的 32 位防火墙 mark 选择路由表；PPe-first 模式最多支持 8 条，网关自身出网流量会自动防环放行。') + ' ' + marksInfo);
		var s = m.section(form.GridSection, 'policy_route', _('策略路由'),
			_('点击“详情”编辑网关、出口设备、mark 与路由表编号。'));
		s.anonymous = false;
		s.addremove = true;
		s.addbtntitle = _('添加策略路由');
		s.delbtntitle = _('删除策略路由');
		s.sectiontitle = function(section_id) {
			var display = uci.get('npu_policy', section_id, 'name');
			return (display && display !== section_id) ? '%s (%s)'.format(display, section_id) : section_id;
		};
		s.renderRowActions = function(section_id) {
			return this.super('renderRowActions', [ section_id, _('详情') ]);
		};
		s.handleRemove = function(section_id, ev) {
			var refs = findReferencingRules(section_id);
			if (refs.length) {
				ui.addNotification(null, E('p',
					_('无法删除策略路由：仍被规则 %s 引用，请先在“路由标记规则”中修改或删除相关规则。').format(refs.join('、'))),
					'warning');
				return Promise.resolve();
			}
			return this.super('handleRemove', [ section_id, ev ]);
		};

		var o = s.option(form.Value, 'name', _('备注名称'));
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = _('可选，例如：旁路由（留空直接显示标识名）');

		o = s.option(form.DummyValue, '_endpoint', _('网关 / 出口'));
		o.modalonly = false;
		o.cfgvalue = function(sid) {
			var gw = uci.get('npu_policy', sid, 'gateway') || '-';
			var dev = uci.get('npu_policy', sid, 'device') || _('自动');
			return '%s (%s)'.format(gw, dev);
		};
		o.render = function(option_index, section_id, in_table) {
			return in_table ? this.super('render', [ option_index, section_id, in_table ]) : E([]);
		};

		o = s.option(form.DummyValue, '_mark_table', _('Mark / 路由表'));
		o.modalonly = false;
		o.cfgvalue = function(sid) {
			var mk = uci.get('npu_policy', sid, 'mark') || '-';
			var tb = uci.get('npu_policy', sid, 'table') || '-';
			return '%s / 表 %s'.format(mk, tb);
		};
		o.render = function(option_index, section_id, in_table) {
			return in_table ? this.super('render', [ option_index, section_id, in_table ]) : E([]);
		};

		o = s.option(form.Value, 'gateway', _('网关地址'));
		o.modalonly = true;
		o.datatype = 'ip4addr(true)';
		o.placeholder = '192.168.99.254';
		o.rmempty = false;

		o = s.option(form.ListValue, 'device', _('出口设备'),
			_('可选：指定转发出口（如 br-lan / lan1）；选择“自动”时由内核路由表解析出口，PPe-first 同样支持单向硬件卸载。'));
		o.modalonly = true;
		o.rmempty = true;
		var choices = deviceChoices(data[2], configured_devices);
		Object.keys(choices).forEach(function(name) {
			o.value(name, choices[name]);
		});

		o = s.option(form.Value, 'mark', _('防火墙 mark'),
			_('非零的 32 位十六进制（如 0x100）或正整数；每条策略路由必须唯一。'));
		o.modalonly = true;
		o.placeholder = '0x100';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var parsed = parseMarkValue(value);
			if (isNaN(parsed))
				return _('请输入非零 32 位十六进制（如 0x100）或正整数');
			var dup = uci.sections('npu_policy', 'policy_route').some(function(sec) {
				if (sec['.name'] == section_id)
					return false;
				return parseMarkValue(sec.mark) == parsed;
			});
			if (dup)
				return _('防火墙 mark 与其他策略路由重复');
			return true;
		};

		o = s.option(form.Value, 'table', _('路由表编号'),
			_('1 ~ 2147483647 之间唯一编号，不可占用系统保留表 253/254/255。'));
		o.modalonly = true;
		o.datatype = 'range(1,2147483647)';
		o.placeholder = '100';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var num = Number(value);
			if (!/^\d+$/.test(String(value || '').trim()) || isNaN(num) || num < 1 || num > 2147483647)
				return _('请输入 1 到 2147483647 之间的整数');
			if (num == 253 || num == 254 || num == 255)
				return _('253 / 254 / 255 为 Linux 系统保留路由表，请换用其他编号（如 100）');
			var dup = uci.sections('npu_policy', 'policy_route').some(function(sec) {
				if (sec['.name'] == section_id)
					return false;
				return Number(sec.table) == num;
			});
			if (dup)
				return _('路由表编号与其他策略路由重复');
			return true;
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
