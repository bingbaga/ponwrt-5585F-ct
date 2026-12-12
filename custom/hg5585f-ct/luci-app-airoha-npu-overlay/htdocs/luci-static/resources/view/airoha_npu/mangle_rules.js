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
		var engine = status.engine || uci.get('npu_policy', 'settings', 'engine') || 'ppe';
		var m = new form.Map('npu_policy', _('PPe-first Policy Mangle Rules'),
			_('PPe-first mode keeps FE IFC off and evaluates address lists (such as CN) in Linux nftables on first packets only. Direct rules stay conntrack-tracked for normal bidirectional PPe offload; policy-route rules bind mature IPv4 TCP/UDP flows into one-way PPe FOEs automatically. Drag rows to reorder.'));
		var banner = m.section(form.NamedSection, 'settings', 'settings', _('Global Policy Engine Settings'));
		var o = banner.option(form.Flag, 'enabled', _('Enable policy service'));
		o.rmempty = false;

		o = banner.option(form.ListValue, 'engine', _('Policy engine'));
		o.value('ppe', _('PPe-first (one-way FOE, FE IFC off)'));
		o.value('npu', _('Legacy NPU Core 6 snapshot (research)'));
		o.default = 'ppe';
		o.rmempty = false;

		o = banner.option(form.Value, 'npu_capture', _('Global NPU capture prefix (deprecated)'),
			_('Deprecated in PPe-first mode and never programmed while engine=ppe. Used only by legacy NPU Core 6 research mode.'));
		o.datatype = 'cidr4';
		o.depends('engine', 'npu');

		o = banner.option(form.DummyValue, '_status', _('Runtime status'));
		o.rawhtml = false;
		o.cfgvalue = function() {
			if (!status.enabled)
				return _('Policy disabled');
			if (engine == 'ppe') {
				if (!status.ppe_status_available)
					return _('PPe-first unavailable: kernel policy_status debugfs missing; Linux fallback active');
				if (status.ifc_enabled)
					return _('PPe-first blocked: FE IFC must be off (overlapping NPU tunnel IFC conflict); Linux fallback active');
				if (status.ppe_policy_active)
					return _('PPe-first active (FE IFC off): marks=%s (%s), candidate=%s, bound=%s, pending=%s, collision=%s, stale=%s, fallback=%s')
						.format(status.policy_marks || 0, status.policy_active_marks || 'none',
							status.policy_candidates || 0, status.policy_bound || 0,
							status.policy_pending || 0, status.policy_collisions || 0,
							status.policy_stale || 0, status.policy_fallback || 0);
				return _('PPe-first standby (FE IFC off): no active policy marks registered; Linux fallback active');
			}
			if (status.npu_enabled)
				return _('Legacy NPU active: %s/%s rules, %s actions, %s lists, %s ranges; flow cache %s hits / %s misses')
					.format(status.npu_rule_count || 0, status.rule_count || 0,
						status.action_count || 0, status.list_count || 0,
						status.ranges || 0, status.flow_hits || 0,
						status.flow_misses || 0);
			return _('Linux fallback active; offload engine unavailable');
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
		o.value('direct', _('Direct (normal routing / PPe flowtable)'));
		o.value('route', _('Policy route (one-way PPe FOE)'));
		o.default = 'direct';
		o.rmempty = false;

		o = s.option(form.ListValue, 'route', _('Policy route'));
		Object.assign(o.value, sectionChoices('policy_route', false));
		o.depends('action', 'route');
		o.rmempty = false;

		o = s.option(form.Flag, 'dec_ttl', _('Decrement TTL'));
		o.default = '1';

		o = s.option(form.DummyValue, '_offload', _('Offload behavior'));
		o.cfgvalue = function(sid) {
			if (uci.get('npu_policy', sid, 'enabled') == '0')
				return _('Disabled');
			var selectedAction = uci.get('npu_policy', sid, 'action') || 'direct';
			if (selectedAction == 'direct')
				return _('Direct (no notrack): normal routing + bidirectional PPe flowtable; zero Core 6 upload');
			var route = uci.get('npu_policy', sid, 'route');
			if (!route)
				return _('Fallback only: policy route missing');
			if (!status.ppe_status_available)
				return _('Fallback only: PPe-first status unavailable');
			if (status.ifc_enabled)
				return _('Fallback only: FE IFC must be off');
			return _('PPe-first candidate: first packets in Linux, mature IPv4 TCP/UDP bound to one-way PPe FOE (collision/unsupported falls back to Linux)');
		};

		reloadPolicy(m);
		return m.render();
	}
});
