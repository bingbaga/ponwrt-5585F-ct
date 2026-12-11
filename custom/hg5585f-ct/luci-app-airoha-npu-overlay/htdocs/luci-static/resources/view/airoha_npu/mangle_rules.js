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
		choices[''] = _('Any');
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
		var m = new form.Map('npu_policy', _('NPU Mangle Rules'),
		_('The first 8 supported enabled rules are evaluated from top to bottom in Core 6. Drag rows to reorder; later rules remain Linux/nftables only.'));
		var banner = m.section(form.NamedSection, 'settings', 'settings', _('Global NPU Settings'));
		var o = banner.option(form.Flag, 'enabled', _('Enable policy service'));
		o.rmempty = false;
		o = banner.option(form.Value, 'npu_capture', _('Global NPU capture prefix'),
			_('FE IFC safety envelope. A broad capture is harmless for correctness because Core 6 checks the exact list before acting.'));
		o.datatype = 'cidr4';
	o = banner.option(form.DummyValue, '_status', _('Runtime status'));
	o.rawhtml = false;
	o.cfgvalue = function() {
		if (!status.enabled) return _('Policy disabled');
			if (status.npu_enabled && status.ppe_inject_verified && !status.ppe_foe_first_verified)
				return _('NPU active: direct traffic uses PPe handoff, but the hardware probe shows IFC still sees mature-flow packets; keep a scoped capture.');
		if (status.npu_enabled) return _('NPU active: %s/%s rules, %s actions, %s lists, %s ranges; flow cache %s hits / %s misses')
			.format(status.npu_rule_count || 0, status.rule_count || 0,
				status.action_count || 0, status.list_count || 0,
				status.ranges || 0, status.flow_hits || 0,
				status.flow_misses || 0);
		return _('Linux fallback active; NPU not active');
	};
		var s = m.section(form.TypedSection, 'rule', _('Mangle Rules'));
		s.anonymous = false;
		s.addremove = true;
		s.sortable = true;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'name', _('Name'));
		o.placeholder = 'LAN to side-router targets';

		o = s.option(form.Value, 'ingress', _('Ingress interface'));
		o.datatype = 'network';
		o.placeholder = 'br-lan';
		o.rmempty = false;

		o = s.option(form.ListValue, 'src_list', _('Source address list'));
		Object.assign(o.value, sectionChoices('address_list', true));
		o.validate = function(section_id, value) {
			if (!value && uci.get('npu_policy', section_id, 'src_invert') == '1')
				return _('Source not-in requires an address list');
			return true;
		};

		o = s.option(form.ListValue, 'src_invert', _('Source list match'));
		o.value('0', _('in'));
		o.value('1', _('not in'));
		o.default = '0';

		o = s.option(form.ListValue, 'dst_list', _('Destination address list'));
		Object.assign(o.value, sectionChoices('address_list', true));
		o.validate = function(section_id, value) {
			if (!value && uci.get('npu_policy', section_id, 'dst_invert') == '1')
				return _('Destination not-in requires an address list');
			return true;
		};

		o = s.option(form.ListValue, 'dst_invert', _('Destination list match'));
		o.value('0', _('in'));
		o.value('1', _('not in'));
		o.default = '0';
		o.validate = function(section_id, value) {
			if (value == '1' && !uci.get('npu_policy', section_id, 'src_list'))
				return _('destination not-in requires source scope');
			return true;
		};

		o = s.option(form.ListValue, 'protocol', _('Protocol'));
		o.value('any', _('Any'));
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');
		o.default = 'any';

		o = s.option(form.Value, 'dport_min', _('Destination port minimum'));
		o.datatype = 'range(0,65535)';
		o.default = '0';
		o.depends('protocol', 'tcp');
		o.depends('protocol', 'udp');
		o = s.option(form.Value, 'dport_max', _('Destination port maximum'));
		o.datatype = 'range(0,65535)';
		o.default = '65535';
		o.depends('protocol', 'tcp');
		o.depends('protocol', 'udp');

		o = s.option(form.ListValue, 'action', _('Action'));
		o.value('direct', _('Direct (PPe preferred)'));
		o.value('linux', _('Direct (Linux only)'));
		o.value('route', _('Policy route'));
		o.default = 'direct';
		o.rmempty = false;

		o = s.option(form.ListValue, 'route', _('Policy route'));
		Object.assign(o.value, sectionChoices('policy_route', false));
		o.depends('action', 'route');
		o.rmempty = false;

		o = s.option(form.Flag, 'dec_ttl', _('Decrement TTL'));
		o.default = '1';

		o = s.option(form.DummyValue, '_npu', _('NPU eligibility'));
		o.cfgvalue = function(sid) {
			if (uci.get('npu_policy', sid, 'enabled') == '0')
				return _('Disabled');
			var first = uci.sections('npu_policy', 'rule').find(function(sec) {
				return uci.get('npu_policy', sec['.name'], 'enabled') != '0';
			});
			var enabledRules = uci.sections('npu_policy', 'rule').filter(function(sec) {
				return uci.get('npu_policy', sec['.name'], 'enabled') != '0';
			});
			var index = enabledRules.findIndex(function(sec) {
				return sec['.name'] == sid;
			});
			if (index < 0 || index >= 8)
				return _('Linux only: outside the first 8 enabled rule slots');
			var selectedAction = uci.get('npu_policy', sid, 'action') || 'direct';
			if (selectedAction == 'linux')
				return _('NPU action 0: explicit Linux/CDM direct fallback');
			if (selectedAction == 'direct') {
				if (status.ppe_ready && status.ppe_inject_verified && !status.ppe_foe_first_verified)
					return _('PPe direct handoff verified; scoped capture required because IFC precedes mature FOE');
				if (status.ppe_ready && status.ppe_inject_verified)
					return _('PPe direct handoff verified with FOE-first hardware behavior');
				return _('PPe preferred; currently resolves to Linux/CDM until the injection probe passes');
			}
			var route = uci.get('npu_policy', sid, 'route');
			if (!route || !uci.get('npu_policy', route, 'device'))
				return _('Linux only: policy-route device is required for NPU redirect');
			var src = uci.get('npu_policy', sid, 'src_list');
			var dst = uci.get('npu_policy', sid, 'dst_list');
			var hasImported = (src && uci.get('npu_policy', src, 'source_file')) ||
				(dst && uci.get('npu_policy', dst, 'source_file'));
			var capture = uci.get('npu_policy', 'settings', 'npu_capture');
			if (!capture)
				return _('Linux only: capture prefix is missing');
			if (hasImported)
				return _('NPU candidate: shared imported list with prefix-epoch cache invalidation');
			return _('NPU candidate: ordered rule, shared list, action ID and flow cache');
		};

		reloadPolicy(m);
		return m.render();
	}
});
