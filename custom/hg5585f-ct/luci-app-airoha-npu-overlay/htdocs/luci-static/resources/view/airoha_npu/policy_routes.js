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
				throw new Error((res.stderr || res.stdout || _('Policy reload failed')).trim());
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
			? _('Active PPe-first marks: %s (FE IFC %s; bound=%s, candidate=%s, collision=%s, fallback=%s)')
				.format(status.policy_active_marks || 'none',
					status.ifc_enabled ? _('ON - conflict') : _('off'),
					status.policy_bound || 0, status.policy_candidates || 0,
					status.policy_collisions || 0, status.policy_fallback || 0)
			: _('PPe-first kernel status unavailable; Linux ip-rule fallback applies.');
		var m = new form.Map('npu_policy', _('PPe-first Policy Routes'),
			_('Routing tables selected by exact 32-bit firewall marks (up to 8 routes in PPe-first mode). ') + marksInfo);
		var s = m.section(form.TypedSection, 'policy_route', _('Policy Routes'));
		s.anonymous = false;
		s.addremove = true;

		var o = s.option(form.Value, 'name', _('Name'));
		o.rmempty = false;

		o = s.option(form.Value, 'gateway', _('Gateway'));
		o.datatype = 'ip4addr';
		o.placeholder = '192.168.99.254';
		o.rmempty = false;

		o = s.option(form.Value, 'device', _('Device'), _('Optional. Example: br-lan'));
		o.datatype = 'network';
		o.placeholder = 'br-lan';

		o = s.option(form.Value, 'mark', _('Firewall mark'), _('Exact non-zero 32-bit hex mark, unique per policy route.'));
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
