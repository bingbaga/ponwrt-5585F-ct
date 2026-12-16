'use strict';
'require fs';
'require form';
'require network';
'require ui';
'require uci';

var CIPHERS = [ 'AES-128-GCM', 'AES-256-GCM', 'CHACHA20-POLY1305', 'AES-256-GCM:AES-128-GCM' ];

function certPath(sid, kind) {
	return '/etc/openvpn/' + sid + '-' + kind + '.pem';
}

function readFile(path) {
	return fs.read(path).catch(function() { return ''; });
}

function writeFile(path, content) {
	// /etc/openvpn is created by the openvpn package; no mkdir (and no ACL for it) needed.
	if (!content || !content.trim())
		return content ? fs.remove(path).catch(function() {}) : Promise.resolve();
	return fs.write(path, content.trim() + '\n').catch(function() {});
}

// Parse an .ovpn profile into the fields this form exposes.
function parseProfile(text) {
	var cfg = { remote: '', rport: '', proto: 'udp', remote_cert_tls: 'server', data_ciphers: '', auth: 'SHA256',
		reneg_sec: '0', verb: '3', disable_dco: '0', auth_user_pass: false, unknown: [] };
	var block = null, buf = [];
	(text || '').replace(/\r/g, '').split('\n').forEach(function(line) {
		var t = line.trim(), m;
		if (block) {
			if (t === '</' + block + '>') { cfg[block] = buf.join('\n') + '\n'; block = null; }
			else buf.push(line);
			return;
		}
		if ((m = /^<([a-z0-9-]+)>$/.exec(t))) { block = m[1]; buf = []; return; }
		if (!t || t[0] === '#' || t[0] === ';')
			return;
		var parts = t.split(/\s+/), key = parts[0], args = parts.slice(1);
		switch (key) {
		case 'proto':
			cfg.proto = (args[0] === 'tcp' || args[0] === 'tcp-client') ? 'tcp-client' : 'udp';
			break;
		case 'remote':
			if (!cfg.remote) {
				var m = /^(.+):(\d+)$/.exec(args[0]);
				if (m) { cfg.remote = m[1]; cfg.rport = m[2]; }
				else { cfg.remote = args[0]; cfg.rport = args[1] || ''; }
			}
			break;
		case 'remote-cert-tls': cfg.remote_cert_tls = args[0] || 'server'; break;
		case 'data-ciphers': cfg.data_ciphers = args[0]; break;
		case 'cipher': cfg.cipher = args[0]; break;
		case 'auth': cfg.auth = args[0]; break;
		case 'reneg-sec': cfg.reneg_sec = args[0]; break;
		case 'redirect-gateway': cfg.defaultroute = '1'; break;
		case 'verb': cfg.verb = args[0]; break;
		case 'disable-dco': cfg.disable_dco = '1'; break;
		case 'auth-user-pass': cfg.auth_user_pass = true; break;
		case 'client': case 'tls-client': case 'dev': case 'dev-type': case 'resolv-retry': case 'nobind':
		case 'persist-key': case 'persist-tun': case 'pull': case 'script-security': case 'float':
			break;
		default:
			cfg.unknown.push(t);
		}
	});
	if (!cfg.data_ciphers && cfg.cipher)
		cfg.data_ciphers = cfg.cipher;
	return cfg;
}

function certField(s, kind, label, description) {
	var o = s.taboption('general', form.TextValue, '_' + kind, label);
	o.rows = 6;
	o.optional = true;
	o.rmempty = true;
	o.description = description;
	o.cfgvalue = function(sid) { return readFile(certPath(sid, kind)); };
	o.write = function(sid, value) {
		var path = certPath(sid, kind);
		return writeFile(path, value).then(function() {
			if (value && value.trim())
				uci.set('network', sid, kind, path);
			else
				uci.unset('network', sid, kind);
		});
	};
	return o;
}

return network.registerProtocol('openvpn', {
	getI18n: function() {
		return _('OpenVPN');
	},

	getIfname: function() {
		return this._ubus('l3_device') || 'tun-' + this.sid;
	},

	getPackageName: function() {
		return 'openvpn-openssl';
	},

	isFloating: function() {
		return true;
	},

	isVirtual: function() {
		return true;
	},

	getDevices: function() {
		return null;
	},

	containsDevice: function(ifname) {
		return (network.getIfnameOf(ifname) == this.getIfname());
	},

	deleteConfiguration: function() {
		var sid = this.sid;
		[ 'ca', 'cert', 'key', 'tls_auth' ].forEach(function(kind) {
			fs.remove(certPath(sid, kind)).catch(function() {});
		});
	},

	renderFormOptions: function(s) {
		var map = s.map;

		// The interface page already declares the "general" tab.
		if (!s.tabs['general'])
			s.tab('general', _('General Settings'));
		if (!s.tabs['routes'])
			s.tab('routes', _('Routing'));

		// Import: upload or paste an .ovpn profile.
		var imp = s.taboption('general', form.DummyValue, '_import', _('Import .ovpn profile'));
		imp.rawhtml = true;
		imp.renderWidget = function(sectionId) {
			var area = E('textarea', { 'class': 'cbi-input-textarea', 'rows': 6, 'style': 'width:100%', 'placeholder': _('Paste the .ovpn profile here or choose a file above') });
			var status = E('div', { 'class': 'label', 'style': 'margin-top:4px' });
			var file = E('input', { 'type': 'file', 'accept': '.ovpn,.conf,.txt', 'style': 'margin-bottom:4px' });
			file.addEventListener('change', function(ev) {
				var f = ev.target.files && ev.target.files[0];
				if (!f) return;
				var r = new FileReader();
				r.onload = function() { area.value = r.result; };
				r.readAsText(f);
			});
			var apply = function() {
				var cfg = parseProfile(area.value);
				var set = function(name, value) {
					s.children.forEach(function(opt) {
						if (opt.option !== name || !opt.getUIElement)
							return;
						// getUIElement() resolves a promise until the widget is rendered,
						// and returns the widget itself afterwards.
						var el = opt.getUIElement(sectionId);
						if (el && typeof el.then === 'function')
							el.then(function(w) { w.setValue(value); });
						else if (el)
							el.setValue(value);
					});
				};
				set('remote', cfg.remote);
				set('rport', cfg.rport);
				set('ovpnproto', cfg.proto);
				set('data_ciphers', cfg.data_ciphers);
				set('auth', cfg.auth);
				set('remote_cert_tls', cfg.remote_cert_tls);
				set('reneg_sec', cfg.reneg_sec);
				set('verb', cfg.verb);
				set('disable_dco', cfg.disable_dco);
				if (cfg.defaultroute)
					set('defaultroute', '1');
				set('_ca', cfg.ca || '');
				set('_cert', cfg.cert || '');
				set('_key', cfg.key || '');
				set('_tls_auth', cfg.tls_auth || '');
				if (cfg.auth_user_pass)
					set('username', uci.get('network', sectionId, 'username') || '');
				status.textContent = _('Imported: %s. Review the fields, then click "Save & Apply" at the bottom.').format(cfg.remote || _('no server')) +
					(cfg.unknown.length ? ' ' + _('Ignored directives:') + ' ' + cfg.unknown.join(', ') : '');
			};
			return E('div', { 'class': 'cbi-value-field', 'style': 'flex:1 1 100%' }, [
				E('div', {}, [ file ]),
				area,
				E('div', { 'style': 'margin-top:4px' }, [
					E('button', { 'type': 'button', 'class': 'btn cbi-button-action', 'click': apply }, _('Parse profile'))
				]),
				status
			]);
		};

		// Connection. netifd does not imply --client, so keep it explicit.
		var client = s.taboption('general', form.Flag, 'client', _('Client mode'), _('Connect to a server and accept pushed settings.'));
		client.default = '1';
		client.rmempty = false;
		client.readonly = true;

		var remote = s.taboption('general', form.Value, 'remote', _('Server'), _('Server address or host name.'));
		remote.datatype = 'host';
		remote.rmempty = false;

		var rport = s.taboption('general', form.Value, 'rport', _('Server port'), _('Default OpenVPN port is 1194.'));

		var dev = s.taboption('general', form.Value, 'dev', _('TUN device name'), _('Fixed interface name, e.g. "ovpn-szt", so firewall zones and scripts can reference it. Leave empty for an automatic tun0, tun1...'));
		dev.optional = true;
		dev.rmempty = true;
		dev.placeholder = 'ovpn-szt';
		dev.validate = function(sid, value) {
			if (!value)
				return true;
			return /^[a-zA-Z0-9_-]{1,15}$/.test(value) ? true : _('Use 1 to 15 letters, digits, "-" or "_".');
		};
		rport.datatype = 'port';
		rport.placeholder = '1194';
		rport.optional = true;
		rport.rmempty = true;

		var proto = s.taboption('general', form.ListValue, 'ovpnproto', _('Protocol'));
		proto.value('udp', 'UDP');
		proto.value('tcp-client', 'TCP');
		proto.default = 'udp';
		proto.rmempty = false;

		var user = s.taboption('general', form.Value, 'username', _('Username'), _('Only needed when the server uses password authentication.'));
		user.optional = true;
		var pass = s.taboption('general', form.Value, 'password', _('Password'));
		pass.password = true;
		pass.optional = true;

		certField(s, 'ca', _('CA certificate'), _('Paste the <ca> block from the profile.'));
		certField(s, 'cert', _('Client certificate'), _('Optional: paste the <cert> block for certificate authentication.'));
		certField(s, 'key', _('Client key'), _('Optional: paste the <key> block for certificate authentication.'));
		certField(s, 'tls_auth', _('TLS auth / crypt key'), _('Optional: paste the <tls-auth> or <tls-crypt> block.'));

		// A value field with suggestions: profiles may legitimately use
		// ciphers outside the suggested AEAD list (e.g. AES-256-CBC with an HMAC).
		var ciphers = s.taboption('general', form.Value, 'data_ciphers', _('Data channel cipher'));
		CIPHERS.forEach(function(c) { ciphers.value(c, c); });
		ciphers.default = 'AES-128-GCM';
		ciphers.rmempty = false;
		// netifd expects data_ciphers as a uci list.
		ciphers.cfgvalue = function(sid) {
			var v = uci.get('network', sid, 'data_ciphers');
			return Array.isArray(v) ? v[0] : (v || '');
		};
		ciphers.write = function(sid, value) {
			uci.set('network', sid, 'data_ciphers', value ? [ value ] : null);
		};

		var auth = s.taboption('general', form.ListValue, 'auth', _('HMAC digest'));
		[ 'SHA256', 'SHA512', 'SHA1' ].forEach(function(a) { auth.value(a, a); });
		auth.default = 'SHA256';
		auth.rmempty = false;

		var rct = s.taboption('general', form.ListValue, 'remote_cert_tls', _('Verify server certificate'), _('Require the server certificate to carry the "server" role.'));
		rct.value('server', _('Enabled'));
		rct.value('', _('Disabled'));
		rct.default = 'server';
		rct.optional = true;
		rct.rmempty = true;

		var dco = s.taboption('general', form.Flag, 'disable_dco', _('Disable data channel offload'), _('This firmware has no ovpn-dco kernel module, keep this enabled.'));
		dco.default = '1';
		dco.rmempty = false;

		var reneg = s.taboption('general', form.Value, 'reneg_sec', _('Renegotiate after (seconds)'), _('0 disables periodic TLS renegotiation.'));
		reneg.datatype = 'uinteger';
		reneg.default = '0';

		var verb = s.taboption('general', form.Value, 'verb', _('Log verbosity'), _('0 to 6; 3 is enough for normal use.'));
		verb.datatype = 'range(0,6)';
		verb.default = '3';

		// Routing.
		var pull = s.taboption('routes', form.Flag, 'pull_routes', _('Accept routes pushed by the server'), _('When disabled, no route is installed through the tunnel.'));
		pull.default = '1';
		pull.rmempty = false;
		pull.cfgvalue = function(sid) {
			return uci.get('network', sid, 'route_nopull') === '1' ? '0' : '1';
		};
		pull.write = function(sid, value) {
			if (value === '1')
				uci.unset('network', sid, 'route_nopull');
			else
				uci.set('network', sid, 'route_nopull', '1');
		};

		var def = s.taboption('routes', form.Flag, 'defaultroute', _('Use the tunnel as default route'), _('When enabled, all traffic uses the tunnel. When disabled, only the pushed subnets use the tunnel and the WAN keeps the default route.'));
		def.default = '0';
		def.rmempty = false;
		def.cfgvalue = function(sid) {
			return uci.get('network', sid, 'defaultroute') === '1' ? '1' : '0';
		};
		def.write = function(sid, value) {
			if (value === '1') {
				uci.set('network', sid, 'defaultroute', '1');
				uci.unset('network', sid, 'metric');
			}
			else {
				uci.unset('network', sid, 'defaultroute');
				uci.set('network', sid, 'metric', '1000');
			}
		};
	}
});
