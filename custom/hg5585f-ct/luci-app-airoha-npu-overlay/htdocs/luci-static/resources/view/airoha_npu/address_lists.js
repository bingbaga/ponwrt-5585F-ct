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
		var m = new form.Map('npu_policy', _('NPU Address Lists'),
			_('Named IPv4 prefix sets used by mangle rules. Up to 64 entries per selected list can run in the fixed Core 6 matcher.'));
		var s = m.section(form.TypedSection, 'address_list', _('Address Lists'));
		s.anonymous = false;
		s.addremove = true;

		var o = s.option(form.Value, 'name', _('Name'));
		o.rmempty = false;
		o.placeholder = 'LAN clients';

		o = s.option(form.DynamicList, 'entry', _('IPv4 prefixes'));
		o.datatype = 'cidr4';
		o.placeholder = '192.168.1.0/24';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var parts = (value || '').split('/');
			var octets = parts[0].split('.');
			var prefix = Number(parts[1]);
			if (parts.length != 2 || octets.length != 4 || isNaN(prefix) || prefix < 0 || prefix > 32 ||
			    octets.some(function(octet) { return !/^\d{1,3}$/.test(octet) || Number(octet) > 255; }))
				return _('Enter an IPv4 CIDR such as 192.168.1.0/24');
			return true;
		};

		reloadPolicy(m);
		return m.render();
	}
});
