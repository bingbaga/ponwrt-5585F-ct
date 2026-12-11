'use strict';
'require view';
'require form';
'require uci';
'require fs';

function reloadPolicy(map) {
	var save = map.save.bind(map);
	map.save = function(cb, silent) {
		return save(cb, silent).then(function() {
			return fs.exec('/etc/init.d/npu-policy', [ 'reload' ]);
		}).then(function(res) {
			if (res && res.code)
				throw new Error((res.stderr || res.stdout || _('Policy reload failed')).trim());
		});
	};
}

return view.extend({
	load: function() {
		return uci.load('npu_policy');
	},

	render: function() {
		var m = new form.Map('npu_policy', _('NPU Policy Routes'),
			_('Routing tables selected by mangle marks. The device is optional when the kernel can resolve the gateway route.'));
		var s = m.section(form.TypedSection, 'policy_route', _('Policy Routes'));
		s.anonymous = false;
		s.addremove = true;

		var o = s.option(form.Value, 'name', _('Name'));
		o.rmempty = false;

		o = s.option(form.Value, 'gateway', _('Gateway'));
		o.datatype = 'ip4addr';
		o.placeholder = '192.168.1.155';
		o.rmempty = false;

		o = s.option(form.Value, 'device', _('Device'), _('Optional. Example: br-lan'));
		o.datatype = 'network';
		o.placeholder = 'br-lan';

		o = s.option(form.Value, 'mark', _('Firewall mark'));
		o.datatype = 'hexint';
		o.placeholder = '0x100';
		o.rmempty = false;

		o = s.option(form.Value, 'table', _('Routing table'));
		o.datatype = 'range(1,2147483647)';
		o.placeholder = '100';
		o.rmempty = false;

		reloadPolicy(m);
		return m.render();
	}
});
