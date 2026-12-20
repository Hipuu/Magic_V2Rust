// Behavioral oracle for the mv2r-core port.
//
// Evaluates the original WebUI generator (reference copies under
// rust/references/webroot, byte-identical to app/src/main/assets/webroot at
// v7.1.6) in a Node vm and writes goldens consumed by the Rust tests.
//
// Run: node rust/tools/helper-oracle.mjs
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..');
const ref = path.join(repo, 'rust', 'references', 'webroot');
const outDir = path.join(repo, 'rust', 'crates', 'mv2r-core', 'tests', 'fixtures');
fs.mkdirSync(outDir, { recursive: true });

function makeContext() {
  const ctx = {
    console,
    JSON, Math, Date, RegExp, Object, Array, String, Number, Boolean, Error, TypeError, RangeError,
    parseInt, parseFloat, isNaN, isFinite, encodeURIComponent, decodeURIComponent, escape, unescape,
    atob: (s) => Buffer.from(String(s), 'base64').toString('binary'),
    btoa: (s) => Buffer.from(String(s), 'binary').toString('base64'),
    TextEncoder, TextDecoder, URL, URLSearchParams, setTimeout, clearTimeout,
  };
  ctx.window = ctx; ctx.globalThis = ctx; ctx.self = ctx;
  ctx.localStorage = { _d: {}, getItem(k) { return Object.prototype.hasOwnProperty.call(this._d, k) ? this._d[k] : null; }, setItem(k, v) { this._d[k] = String(v); }, removeItem(k) { delete this._d[k]; } };
  ctx.document = { addEventListener() {}, getElementById() { return null; }, querySelector() { return null; }, querySelectorAll() { return []; }, createElement() { return {}; }, body: {} };
  ctx.navigator = { userAgent: 'node-oracle' };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(ref, 'helper.js'), 'utf8'), ctx, { filename: 'helper.js' });
  vm.runInContext(fs.readFileSync(path.join(ref, 'vars.js'), 'utf8'), ctx, { filename: 'vars.js' });
  return ctx;
}

function evalIn(ctx, code) { return vm.runInContext(code, ctx); }

function freshSettings(ctx) {
  // advSettings is a top-level `let` in vars.js; deep clone through JSON.
  return JSON.parse(evalIn(ctx, 'JSON.stringify(advSettings)'));
}

function b64(s) { return Buffer.from(s, 'utf8').toString('base64'); }
function b64url(s) { return Buffer.from(s, 'utf8').toString('base64url'); }

function runConvert(ctx, uri, settings, opts = {}) {
  // Reset the per-case globals the generator reads.
  evalIn(ctx, 'delete globalThis.hostsFileText; delete globalThis.MV_REMOTE;');
  if (opts.hostsFileText !== undefined) ctx.__h = opts.hostsFileText;
  if (opts.hostsFileText !== undefined) evalIn(ctx, 'hostsFileText = __h; delete globalThis.__h;');
  if (opts.socks) evalIn(ctx, `SOCKS_TEST_ADDR = ${JSON.stringify(opts.socks[0])}; SOCKS_TEST_PORT = ${Number(opts.socks[1])};`);
  if (opts.packages) {
    const pkgs = opts.packages;
    ctx.ksu = { getPackagesInfo(req) { const want = JSON.parse(req); return JSON.stringify(pkgs.filter(p => want.includes(p.packageName))); } };
  } else delete ctx.ksu;
  if (opts.userUidCache) ctx.localStorage.setItem('mv_user_uid_cache', JSON.stringify(opts.userUidCache));
  else ctx.localStorage.removeItem('mv_user_uid_cache');
  delete ctx.__mvUserUids;
  if (opts.isPc) ctx.MV_REMOTE = { info: { platform: 'pc' } };
  return ctx.convert_uri_to_xray_json(uri, settings, !!opts.isNonRoot);
}

// ---------------------------------------------------------------------------
// URI corpus
// ---------------------------------------------------------------------------
const VLESS_UUID = '11111111-2222-3333-4444-555555555555';
const VMESS_OBJ = (over = {}) => ({ v: '2', ps: 'vm', add: 'vm.example.com', port: '443', id: VLESS_UUID, aid: '0', scy: 'auto', net: 'ws', type: 'none', host: 'cdn.example.com', path: '/vm', tls: 'tls', sni: 'vm.example.com', alpn: 'h2,http/1.1', ...over });
const VMESS = (over) => 'vmess://' + b64(JSON.stringify(VMESS_OBJ(over)));
const SS_AES = 'aes-256-gcm';
const SS_USER = b64(SS_AES + ':p@ss:word');

const CONVERT_CASES = [
  ['vless-tcp-tls', `vless://${VLESS_UUID}@example.com:443?security=tls&sni=example.com&type=tcp&fp=chrome#VLESS%20Node`],
  ['vless-plain', `vless://${VLESS_UUID}@example.com:443?type=tcp#plain`],
  ['vless-ws-tls', `vless://${VLESS_UUID}@example.com:8443?security=tls&sni=example.com&type=ws&path=%2Fws&host=cdn.example.com&alpn=h2,http/1.1&ech=echdata&vcn=example.com&pcs=pin1&fp=firefox#WS`],
  ['vless-ws-plain', `vless://${VLESS_UUID}@example.com:80?type=ws&path=%2Fws&host=cdn.example.com#WS-plain`],
  ['vless-reality-grpc', `vless://${VLESS_UUID}@1.2.3.4:443?security=reality&sni=www.example.com&fp=chrome&pbk=PUBKEY&sid=abcd&spx=%2F&pqv=verify&type=grpc&serviceName=svc&mode=multi&authority=auth.example.com#R`],
  ['vless-flow-encryption', `vless://${VLESS_UUID}@example.com:443?security=tls&type=tcp&flow=xtls-rprx-vision&encryption=mlkem768x25519plus.native.0rtt.abc#vision`],
  ['vless-tcp-http-header', `vless://${VLESS_UUID}@example.com:80?type=tcp&headerType=http&path=%2Fa,%2Fb&host=a.com,b.com#tcphttp`],
  ['vless-kcp', `vless://${VLESS_UUID}@example.com:443?type=kcp&headerType=wechat-video&seed=seed123#kcp`],
  ['vless-httpupgrade', `vless://${VLESS_UUID}@example.com:443?type=httpupgrade&path=%2Fup&host=up.example.com#hu`],
  ['vless-xhttp', `vless://${VLESS_UUID}@example.com:443?type=xhttp&path=%2Fx&host=x.example.com&mode=packet-up&extra=${encodeURIComponent(JSON.stringify({ xmux: { maxConcurrency: 16 }, scMaxEachPostBytes: 1000000 }))}#xh`],
  ['vless-xhttp-splithttp-auto', `vless://${VLESS_UUID}@example.com:443?type=splithttp&path=%2Fx#sh`],
  ['vless-h2', `vless://${VLESS_UUID}@example.com:443?type=h2&path=%2Fh2&host=a.example.com,%20b.example.com#h2`],
  ['vless-xdrive', `vless://${VLESS_UUID}@example.com:443?type=xdrive&service=google-drive&folder=folder1&secrets=cid,secret,refresh&extra=${encodeURIComponent(JSON.stringify({ eagerWindowMs: 5000 }))}&encryption=mlkem768x25519plus.native.0rtt.abc#xd`],
  ['vless-ipv6', `vless://${VLESS_UUID}@[2001:db8::1]:443?security=tls&type=ws&path=%2F6#v6`],
  ['vless-ipv6-bare', `vless://${VLESS_UUID}@2001:db8::1:443?security=tls&type=tcp#v6bare`],
  ['vless-fm', `vless://${VLESS_UUID}@example.com:443?security=tls&type=tcp&fm=${encodeURIComponent(JSON.stringify({ tcp: [{ type: 'fragment', settings: { length: '5-10' } }], quicParams: { maxIdleTimeout: 30 } }))}#fm`],
  ['trojan-tcp-tls', `trojan://p%40ss@trojan.example.com:443?security=tls&sni=trojan.example.com&type=tcp&alpn=h2#T`],
  ['trojan-plain', `trojan://pass123@trojan.example.com:80?type=tcp#Tplain`],
  ['trojan-reality-ws', `trojan://pass123@trojan.example.com:443?security=reality&sni=r.example.com&pbk=PK&sid=01&spx=%2F&type=ws&path=%2Ftw&host=tw.example.com#Trw`],
  ['trojan-xdrive-error', `trojan://pass123@trojan.example.com:443?type=xdrive#bad`],
  ['vmess-ws-tls', VMESS()],
  ['vmess-tcp-plain', VMESS({ net: 'tcp', tls: '', host: '', path: '', type: 'none', alpn: '' })],
  ['vmess-tcp-http', VMESS({ net: 'tcp', type: 'http', path: '/a,/b', host: 'a.com,b.com', tls: 'tls', alpn: '' })],
  ['vmess-grpc', VMESS({ net: 'grpc', path: 'svc', mode: 'multi', type: 'gun', tls: 'tls', alpn: '', authority: 'auth.example.com' })],
  ['vmess-h2', VMESS({ net: 'h2', path: '/h2', host: 'a.com, b.com', tls: 'tls', alpn: '', type: 'none' })],
  ['vmess-kcp', VMESS({ net: 'kcp', path: '', host: '', tls: '', type: 'wechat-video', seed: 's1', alpn: '' })],
  ['vmess-quic', VMESS({ net: 'quic', path: '', host: '', tls: '', type: 'srtp', alpn: '' })],
  ['vmess-httpupgrade', VMESS({ net: 'httpupgrade', path: '/hu', host: 'hu.example.com', alpn: '' })],
  ['vmess-xhttp', VMESS({ net: 'xhttp', path: '/xh', host: 'xh.example.com', mode: 'stream-up', extra: JSON.stringify({ xmux: { maxConcurrency: 8 } }), alpn: '' })],
  ['vmess-ech-pcs-vcn', VMESS({ ech: 'ECH', vcn: 'vcn.example.com', pcs: 'PIN', alpn: '' })],
  ['vmess-fm', 'vmess://' + b64(JSON.stringify({ ...VMESS_OBJ(), fm: JSON.stringify({ udp: [{ type: 'salamander', settings: { password: 'pw' } }] }) }))],
  ['vmess-aid-number', VMESS({ aid: 4, net: 'ws', alpn: '' })],
  ['vmess-bad-base64', 'vmess://!!!not-base64!!!'],
  ['ss-sip002', `ss://${SS_USER}@ss.example.com:8388#SS`],
  ['ss-urlsafe-padding', `ss://${b64url(SS_AES + ':secret')}@ss.example.com:8388/?type=tcp#SSurl`],
  ['ss-plain', `ss://${encodeURIComponent(SS_AES + ':' + 'p@ss')}@ss.example.com:8388#SSplain`],
  ['ss-legacy-whole', `ss://${b64(SS_AES + ':legacy@ss.example.com:8388')}#SSlegacy`],
  ['ss-ws-tls-ext', `ss://${SS_USER}@ss.example.com:443?type=ws&security=tls&sni=ss.example.com&path=%2Fss&host=ss.example.com&fp=chrome#SSws`],
  ['ss-grpc-reality', `ss://${SS_USER}@ss.example.com:443?type=grpc&security=reality&serviceName=gs&sni=r.example.com&pbk=PK&sid=ab&spx=%2F#SSgrpc`],
  ['ss-plugin-v2ray-tls', `ss://${SS_USER}@ss.example.com:443?plugin=${encodeURIComponent('v2ray-plugin;tls;host=cdn.example.com;path=/ws')}#SSplugin`],
  ['ss-plugin-v2ray-quic', `ss://${SS_USER}@ss.example.com:443?plugin=${encodeURIComponent('v2ray-plugin;mode=quic')}#SSquic`],
  ['ss-ipv6', `ss://${SS_USER}@[2001:db8::2]:8388#SSv6`],
  ['ss-missing-at', 'ss://notbase64'],
  ['wg-basic', `wg://${encodeURIComponent('cHJpdmF0ZStrZXkvPQ==')}@wg.example.com:51820?publickey=${encodeURIComponent('cHVibGljK2tleS89')}&presharedkey=psk&address=10.0.0.2%2F32%2Cfd00%3A%3A2%2F128&mtu=1280&reserved=1,2,3#WG`],
  ['wg-no-auth', 'wg://wg.example.com:51820?pk=PK#WGnoauth'],
  ['hy2-obfs-brutal', `hy2://${encodeURIComponent('p@ss:word')}@hy.example.com:443?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=obfspw&down=100%20mbps&up=50%20mbps&alpn=h3,h2&ech=ECH&pinSHA256=AA:BB:CC:DD&udpIdleTimeout=999#HY`],
  ['hy2-gecko-hop', `hysteria2://auth@hy.example.com:8443?obfs=gecko&obfsPassword=geckopw&minPacketSize=900&maxPacketSize=600&mport=20000-30000&hopInterval=45&insecure=0#HYg`],
  ['hy2-pin-pcs', `hy2://auth@hy.example.com:443?pcs=abcdef&pinSHA256=0123456789abcdef#HYp`],
  ['masque-warp', `masque://${encodeURIComponent('warp-private-key')}@mq.example.com:443?type=masque&security=tls&publickey=warp-pub&address=172.16.0.2%2F32%2Cfd00%3A%3A3%2F128&sni=mq.example.com&alpn=h3&fp=chrome&pcs=PIN&vcn=mq.example.com&dns=1.1.1.1,8.8.8.8&headers=${encodeURIComponent(JSON.stringify({ 'X-Test': '1' }))}#MQ`],
  ['masque-basic', 'masque://user:p%40ss@mq.example.com:443?security=tls&host=front.example.com&path=%2Fmq#MQbasic'],
  ['socks-auth', 'socks://user:p%40ss@socks.example.com:1080#SOCKS'],
  ['socks5-noauth', 'socks5://[2001:db8::3]:1080#SOCKS6'],
  ['http-basic', 'http://user:pass@proxy.example.com:8080#HTTP'],
  ['https-plain', 'https://proxy.example.com#HTTPS'],
  ['freedom-direct', 'freedom://direct#direct'],
  ['chain-two', 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([`vless://${VLESS_UUID}@entry.example.com:443?security=tls&type=ws&path=%2Fe#H1`, 'trojan://pw@exit.example.com:443?security=tls#H2']))],
  ['chain-legacy-two', `chain://localhost/?hop1=${encodeURIComponent(`vless://${VLESS_UUID}@entry.example.com:443?security=tls#H1`)}&hop2=${encodeURIComponent('socks://user:pass@exit.example.com:1080#H2')}`],
  ['chain-too-few', 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([`vless://${VLESS_UUID}@entry.example.com:443#H1`]))],
  ['chain-nested', 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([`vless://${VLESS_UUID}@entry.example.com:443#H1`, 'chain://localhost/?hopList=%5B%5D']))],
  ['chain-empty-hop', 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([`vless://${VLESS_UUID}@entry.example.com:443#H1`, '  ']))],
  ['unsupported', 'foo://bar'],
  ['empty', '   '],
];

// Settings variants used by the convert goldens.
function settingsVariants(ctx) {
  const base = freshSettings(ctx);
  const v = {};
  v.defaults = null; // triggers the generator's own default settings
  v.empty = {};
  v.full = base;
  v.fullLocalDns = { ...base, localDns: true, queryStrategy: 'UseIP', foreignDns: 'localdns, https://dns.google/dns-query, 8.8.8.8, tls://dns.example.com:853, quic+local://223.5.5.5', directDns: 'localdns, 223.5.5.5, quic+local://223.6.6.6', directDnsDomains: 'geosite:cn, geosite:private', dnsOutboundDomain: 'localdns, 9.9.9.9, fakedns, 9.9.9.9', dnsSystemResolveOutbound: false };
  v.fullLocalDnsFake = { ...base, localDns: true, fakeDnsLocal: true, enableIPv6: true, sniffing: true, routeOnly: true, queryStrategy: 'UseIPv6' };
  v.fullLocalDnsCustomDirect = { ...base, localDns: true, directDnsDomains: 'domain:example.com, geosite:cn', directDns: '223.5.5.5' };
  v.fullLocalDnsEmptyForeign = { ...base, localDns: true, foreignDns: '', directDns: '', localDns2: true };
  v.fullEngineOpts = { ...base, dnsDisableCache: true, dnsServeStale: true, dnsServeExpiredTTL: 3600, dnsDisableFallback: true, dnsDisableFallbackIfMatch: true, dnsParallelQuery: false, dnsUseSystemHosts: true, preferIpv6: true, queryStrategy: 'Bogus' };
  v.fullEngineOpts2 = { ...base, dnsDisableCache: false, dnsServeStale: true, dnsServeExpiredTTL: 120, dnsDisableFallback: false, dnsDisableFallbackIfMatch: true, dnsParallelQuery: true, dnsUseSystemHosts: false };
  v.fullEngineOpts3 = { ...base, sync: 1, dnsDisableCache: false, dnsServeStale: false, dnsDisableFallback: false, dnsDisableFallbackIfMatch: false, dnsParallelQuery: undefined, preferIpv6: true };
  v.fullHijackOff = { ...base, hijackDns: false, dnsViaProxy: false, localDns: true };
  v.fullExposeSocks = { ...base, exposeSocks: true, exposeSocksPort: 10808, enableIPv6: true };
  v.fullExposeSocksAuth = { ...base, exposeSocks: true, exposeSocksPort: 12345, exposeSocksAuth: true, exposeSocksUser: 'alice', exposeSocksPass: 's3cret' };
  v.fullExposeSocksBad = { ...base, exposeSocks: true, exposeSocksPort: 80, exposeSocksAuth: true, exposeSocksUser: 'alice' };
  v.fullMuxFragment = { ...base, mux: true, mux_connections: 16, fragment: true, fragment_packets: '1-3', fragment_length: '10-20', fragment_interval: '5-10', mtu: 1400 };
  v.fullBpf = { ...base, rootEngine: 'bpf2socks', bpfToken: '0123456789abcdef0123456789abcdef', enableIPv6: false };
  v.fullBpfV6 = { ...base, rootEngine: 'bpf2socks', bpfToken: '0123456789abcdef0123456789abcdef', enableIPv6: true, mtu: 100 };
  v.fullRules = {
    ...base,
    domainStrategy: 'IPIfNonMatch',
    routeNodeUris: { 'Node A': `vless://${VLESS_UUID}@a.example.com:443?security=tls#A`, 'Chain B': 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([`vless://${VLESS_UUID}@h1.example.com:443#H1`, 'trojan://pw@h2.example.com:443#H2'])), 'Missing': '' },
    extOutbounds: { 'ext-a': `trojan://pw@ext.example.com:443?security=tls#EA`, 'ext-chain': 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([`vless://${VLESS_UUID}@e1.example.com:443#E1`, 'socks://e2.example.com:1080#E2'])) },
    policyGroupsResolved: [
      { id: 'g1', type: 'leastPing', uris: [`vless://${VLESS_UUID}@p1.example.com:443?security=tls#P1`, 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([`vless://${VLESS_UUID}@c1.example.com:443#C1`, 'socks://c2.example.com:1080#C2']))] },
      { id: 'g2', type: 'leastLoad', uris: ['trojan://pw@p2.example.com:443#P2'] },
      { id: 'g3', type: 'roundRobin', uris: ['trojan://pw@p3.example.com:443#P3'] },
      { id: 'g4', type: 'bogus', uris: ['trojan://pw@p4.example.com:443#P4'] },
      { id: 'g5', type: 'random', uris: ['not a uri'] },
      { id: 'bad id!', type: 'random', uris: ['trojan://pw@p5.example.com:443#P5'] },
    ],
    activeGroupId: 'g1',
    routingRules: [
      { enabled: true, outboundTag: 'Node A', domain: 'geosite:google, domain:example.com', ip: '1.1.1.1, 8.8.8.8', port: '443', protocol: 'tls, bittorrent', sourceIP: '192.168.1.0/24', sourcePort: '1000-2000', network: 'tcp,udp', process: 'com.example.app, 10001, com.other@10', remarks: 'to node' },
      { enabled: false, outboundTag: 'proxy', domain: 'disabled.example.com' },
      { enabled: true, outboundTag: 'group:g1', domain: 'geosite:youtube' },
      { enabled: true, outboundTag: 'group:missing', domain: 'x.example.com' },
      { enabled: true, outboundTag: 'direct', ip: 'geoip:private' },
      { enabled: true, outboundTag: 'block', port: '443', network: 'udp' },
      { enabled: true, outboundTag: 'Chain B', domain: 'chain.example.com' },
      { enabled: true, outboundTag: 'ext:ext-a', ext: true, domain: 'ext.example.com' },
      { enabled: true, outboundTag: 'ext:ext-chain', ext: true, ip: '2.2.2.0/24' },
      { enabled: true, outboundTag: 'ext:unknown', ext: true, domain: 'u.example.com' },
      { enabled: true, outboundTag: 'Unknown Node', domain: 'u2.example.com' },
      { enabled: true, outboundTag: 'proxy', remarks: 'empty rule' },
      { enabled: true, outboundTag: 'proxy', process: '__unknown_apps__', domain: 'unknownapps.example.com' },
      { enabled: true, outboundTag: 'proxy', process: 'com.missing.app', domain: 'missingapps.example.com' },
      { enabled: true, outboundTag: 'proxy', process: 'com.clone@10', domain: 'cloneapps.example.com' },
      { enabled: true, outboundTag: 'proxy', remarks: 'all-empty-conditions', domain: ' , ', ip: '', port: '  ', protocol: '' },
    ],
  };
  v.fullRulesPc = { ...v.fullRules, routingRules: [{ enabled: true, outboundTag: 'proxy', process: 'curl, wget', domain: 'process.example.com' }, { enabled: true, outboundTag: 'Node A', domain: 'pcnode.example.com' }] };
  return v;
}

const fixtures = { convert: [], convertChain: [], helpers: [], reverse: [] };
const legacyHosts = JSON.stringify({ 'foo.example.com': '1.2.3.4, 5.6.7.8', 'domain:bar.example.com': 'baz.example.com', '!doh.pub': '', 'regexp:^Ad.*': ['1.1.1.1'] });
const repUri = Object.fromEntries(CONVERT_CASES);

function buildConvertFixtures() {
  const ctx = makeContext();
  const variants = settingsVariants(ctx);
  const commonCtx = { packages: [{ packageName: 'com.example.app', uid: 10123 }, { packageName: 'com.other', uid: 10234 }, { packageName: 'com.clone', uid: 10345 }], userUidCache: { 'com.clone@10': 1010345 } };

  // Every URI under three settings presets: generator defaults (null), {} and full advSettings.
  for (const [id, uri] of CONVERT_CASES) {
    for (const [sname, settings] of [['defaults', null], ['empty', {}], ['full', variants.full]]) {
      const opts = { ...commonCtx };
      const expected = runConvert(ctx, uri, settings, opts);
      fixtures.convert.push({ id: `${id}/${sname}`, uri, settings, isNonRoot: false, opts, expected });
    }
  }

  // Every settings variant against representative URIs.
  const reps = ['vless-ws-tls', 'vless-plain', 'vless-xdrive', 'vmess-ws-tls', 'ss-ws-tls-ext', 'wg-basic', 'hy2-obfs-brutal', 'masque-warp', 'socks-auth', 'http-basic', 'freedom-direct', 'chain-two'];
  for (const [sname, settings] of Object.entries(variants)) {
    if (['defaults', 'empty', 'full'].includes(sname)) continue;
    for (const rid of reps) {
      const opts = { ...commonCtx };
      // deterministic bpf token even if settings lack one: skip bpf variants without token
      const expected = runConvert(ctx, repUri[rid], settings, opts);
      fixtures.convert.push({ id: `${rid}/${sname}`, uri: repUri[rid], settings, isNonRoot: false, opts, expected });
    }
  }

  // Non-root mode: socks-test-in port/address (the APK supplies the endpoint).
  for (const [id, uri] of [['vless-ws-tls', repUri['vless-ws-tls']], ['freedom-direct', repUri['freedom-direct']]]) {
    for (const opts of [{ ...commonCtx, isNonRoot: true, socks: ['127.17.1.3', 50808] }, { ...commonCtx, isNonRoot: true, socks: ['127.0.0.1', 23456] }]) {
      const expected = runConvert(ctx, uri, variants.full, opts);
      fixtures.convert.push({ id: `${id}/nonroot-${opts.socks[1] === 23456 ? 'custom' : 'default'}`, uri, settings: variants.full, isNonRoot: true, opts, expected });
    }
  }

  // Hosts file text and legacy customHosts fallback.
  const hostsOpts = [
    { hostsFileText: '# comment\n1.2.3.4 example.com www.example.com # tail\n::1 ipv6host\nbad line\nfe80::1%lo0 zoned\n0.0.0.0 0.0.0.0\n1.2.3.4 example.com duplicate\n!gateway.local\n' },
    { hostsFileText: '' },
  ];
  for (const o of hostsOpts) {
    const opts = { ...commonCtx, ...o };
    const expected = runConvert(ctx, repUri['vless-ws-tls'], variants.full, opts);
    fixtures.convert.push({ id: `hostsfile/${o.hostsFileText ? 'mixed' : 'empty'}`, uri: repUri['vless-ws-tls'], settings: variants.full, isNonRoot: false, opts, expected });
  }
  {
    const opts = { ...commonCtx };
    const settings = { ...variants.full, customHosts: legacyHosts };
    fixtures.convert.push({ id: 'legacyCustomHosts/json', uri: repUri['vless-ws-tls'], settings, isNonRoot: false, opts, expected: runConvert(ctx, repUri['vless-ws-tls'], settings, opts) });
  }
  {
    const opts = { ...commonCtx };
    const settings = { ...variants.full, customHosts: 'domain:googleapis.cn google.com\n!dns.google\n# note\n1.2.3.4 legacy.example.com\n-bad' };
    fixtures.convert.push({ id: 'legacyCustomHosts/text', uri: repUri['vless-ws-tls'], settings, isNonRoot: false, opts, expected: runConvert(ctx, repUri['vless-ws-tls'], settings, opts) });
  }
}

// ---------------------------------------------------------------------------
// Helper function goldens
// ---------------------------------------------------------------------------
function buildHelperFixtures() {
  const ctx = makeContext();
  const add = (id, fn, args, expected) => fixtures.helpers.push({ id, fn, args, expected });

  // normalizeUriIPv6Host
  for (const [i, u] of ['vless://uuid@2001:db8::1:443?x=1#h', 'vless://uuid@[2001:db8::1]:443?x=1', 'wg://key@2606:4700::1:51820', 'hy2://a@2001:db8:0:0::5', 'ss://abc@[::1]:8388', 'http://example.com:8080/x', 'not a uri', 'chain://localhost/?hopList=x'].entries()) {
    add(`normalizeUriIPv6Host/${i}`, 'normalizeUriIPv6Host', [u], ctx.normalizeUriIPv6Host(u));
  }

  // parseCustomHosts
  const customInputs = [
    null, '', '   ', legacyHosts,
    'domain:googleapis.cn google.com\n!dns.google\n# note\n1.2.3.4 legacy.example.com\n-bad\nfoo bar baz\n',
    '{"Example.COM.": "1.2.3.4, 1.2.3.4, ::1", "full:Example.org": ["9.9.9.9", "alias.example"], "regexp:^Ad.*": "1.1.1.1", "": "x", "keyword:Ads": "2.2.2.2"}',
    '{bad json',
    'domain:example.com\n  domain:foo.com   1.2.3.4 5.6.7.8 # c\ngeosite:cn 8.8.8.8\n',
    '1.2.3.4 a.com b.com\n5.6.7.8 a.com\n!a.com\n',
  ];
  for (const [i, inp] of customInputs.entries()) add(`parseCustomHosts/${i}`, 'parseCustomHosts', [inp], ctx.parseCustomHosts(inp));

  // normalizeHostKey / normalizeHostValue
  for (const k of ['Example.COM.', 'domain:Example.COM.', 'full:Foo.Bar', 'keyword:Ads', 'regexp:^Ad.*', 'geosite:CN', 'ext:Foo.dat', '  ', 'plain']) {
    add(`normalizeHostKey/${k}`, 'normalizeHostKey', [k], ctx.normalizeHostKey(k));
  }
  for (const [i, v] of [null, undefined, '', '1.2.3.4', '1.2.3.4 5.6.7.8', '1.2.3.4, alias.com', ['::1', '1.2.3.4', '::1'], ['alias.com', 'b.com'], 'alias.com', '   ', 123, ['  ', '']].entries()) {
    add(`normalizeHostValue/${i}`, 'normalizeHostValue', [v === undefined ? { __undefined: true } : v], ctx.normalizeHostValue(v));
  }

  // isUsableHostsKey / isUsableHostsIp / parseStandardHostsFile / parseStandardHostsDataLine / parseHostsEntries / serializeHostsFile
  const hostKeys = ['example.com', 'sub.example.com.', 'bad host', '-bad.com', 'under_score.com', 'domain:example.com', 'full:a.b', 'keyword:ads', 'regexp:^Ad.*', 'regexp:[', 'geosite:cn', 'ext:extra.dat', '1.2.3.4', '0.0.0.0', 'a'.repeat(64) + '.com', '', 'xn--bcher-kva.example'];
  for (const k of hostKeys) add(`isUsableHostsKey/${k}`, 'isUsableHostsKey', [k], ctx.isUsableHostsKey(k));
  for (const ip of ['1.2.3.4', '::1', '2001:db8::1', 'fe80::1%lo0', '1.2.3.4%eth0', '999.1.1.1', '', 'abc']) add(`isUsableHostsIp/${ip}`, 'isUsableHostsIp', [ip], ctx.isUsableHostsIp(ip));
  const hostsText = '# header\n127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n# comment only\n1.2.3.4 example.com www.example.com # tail\n1.2.3.4 example.com\n5.6.7.8 www.example.com\n192.168.1.1 router.lan\nbad 1.2.3.4\n1.2.3.4\nfe80::1%lo0 zoned\n1.2.3.4 0.0.0.0\n1.2.3.4 bad_host!\n1.2.3.4 domain:ignored.com\n1.2.3.4 -bad.com\n\t10.0.0.1\tnas.local\tNAS\n';
  add('parseStandardHostsFile/mixed', 'parseStandardHostsFile', [hostsText], ctx.parseStandardHostsFile(hostsText));
  add('parseStandardHostsFile/empty', 'parseStandardHostsFile', [''], ctx.parseStandardHostsFile(''));
  for (const line of ['1.2.3.4 example.com www.example.com # c', '# only comment', 'bad line', '1.2.3.4', '::1 localhost', '1.2.3.4 bad_host! good.com', '']) {
    add(`parseStandardHostsDataLine/${line}`, 'parseStandardHostsDataLine', [line], ctx.parseStandardHostsDataLine(line));
  }
  const entries = ctx.parseHostsEntries(hostsText);
  add('parseHostsEntries/mixed', 'parseHostsEntries', [hostsText], entries.map(e => ({ domain: e.domain, ips: [...e.ips] })));
  add('serializeHostsFile/entries', 'serializeHostsFile', [entries.map(e => ({ domain: e.domain, ips: [...e.ips] }))], ctx.serializeHostsFile(entries));
  add('serializeHostsFile/empty', 'serializeHostsFile', [[]], ctx.serializeHostsFile([]));

  // buildDnsHosts
  const adv = freshSettings(ctx);
  add('buildDnsHosts/defaults', 'buildDnsHosts', [{ settings: adv }], ctx.buildDnsHosts(adv));
  add('buildDnsHosts/legacyCustom', 'buildDnsHosts', [{ settings: { ...adv, customHosts: legacyHosts } }], ctx.buildDnsHosts({ ...adv, customHosts: legacyHosts }));
  add('buildDnsHosts/badLegacy', 'buildDnsHosts', [{ settings: { ...adv, customHosts: '{bad' } }], ctx.buildDnsHosts({ ...adv, customHosts: '{bad' }));

  // mergeDnsHosts
  add('mergeDnsHosts/basic', 'mergeDnsHosts', [{ a: ['1.1.1.1'], b: 'x.com', c: ['2.2.2.2'] }, { a: null, b: 'y.com', d: ['3.3.3.3'] }], ctx.mergeDnsHosts({ a: ['1.1.1.1'], b: 'x.com', c: ['2.2.2.2'] }, { a: null, b: 'y.com', d: ['3.3.3.3'] }));

  // chain helpers
  const chainUris = ['chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify(['a', ' b '])), 'chain://localhost/?hop1=aa&hop2=bb', 'CHAIN://localhost/?hopList=notjson', 'vless://x', 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify('notarray'))];
  for (const [i, u] of chainUris.entries()) add(`parseChainHops/${i}`, 'parseChainHops', [u], ctx.parseChainHops(u));
  add('buildChainUri/basic', 'buildChainUri', [['vless://a b', 'trojan://x#y']], ctx.buildChainUri(['vless://a b', 'trojan://x#y']));
  for (const [i, u] of [`vless://${VLESS_UUID}@e.com:443?security=tls#a`, `vless://${VLESS_UUID}@e.com:443?encryption=mlkem#a`, `trojan://p@e.com:443`, `trojan://p@e.com:443?security=tls`, repUri['vless-plain'], repUri['vless-flow-encryption'], 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify(['trojan://p@e.com:443', 'vless://u@x.com:443']))].entries()) {
    add(`isPlainVlessUri/${i}`, 'isPlainVlessUri', [u], ctx.isPlainVlessUri(u));
    add(`isPlainTrojanUri/${i}`, 'isPlainTrojanUri', [u], ctx.isPlainTrojanUri(u));
  }

  // finalmask helpers
  const fmUris = [repUri['vless-fm'], 'vmess://' + b64(JSON.stringify({ ...VMESS_OBJ(), fm: JSON.stringify({ tcp: [{ type: 'x' }] }) })), 'vless://u@h:443?finalmask=' + encodeURIComponent(JSON.stringify({ udp: [{ type: 'u' }] })), 'vless://u@h:443?fm=badjson', 'vless://u@h:443'];
  for (const [i, u] of fmUris.entries()) add(`_extractFinalMaskFromUri/${i}`, '_extractFinalMaskFromUri', [u], ctx._extractFinalMaskFromUri(u));
  const mergeInputs = [
    [{ finalmask: { udp: [{ type: 'salamander', settings: { password: 'x' } }], quicParams: { congestion: 'brutal', brutalUp: '1' } } }, { udp: [{ type: 'udphop' }], quicParams: { maxIdleTimeout: 5 }, tcp: [{ type: 'fragment' }], custom: 7 }],
    [{}, { tcp: [], udp: [], quicParams: { a: 1 }, foo: 'bar' }],
    [{ finalmask: { tcp: ['a'] } }, [{ tcp: ['b'] }]],
    [{}, null],
  ];
  for (const [i, [ss, um]] of mergeInputs.entries()) {
    const ssCopy = JSON.parse(JSON.stringify(ss));
    ctx._mergeFinalMask(ssCopy, um);
    add(`_mergeFinalMask/${i}`, '_mergeFinalMask', [{ ss, userMask: um }], ssCopy);
  }

  // DNS helpers
  for (const [i, s] of [null, {}, { queryStrategy: 'UseSystem' }, { queryStrategy: 'Bogus', preferIpv6: true }, { queryStrategy: 'UseIPv6', preferIpv6: false }].entries()) {
    add(`resolveDnsQueryStrategy/${i}`, 'resolveDnsQueryStrategy', [s], ctx.resolveDnsQueryStrategy(s));
  }
  const engineOptsInputs = [null, {}, { dnsDisableCache: true, dnsServeStale: true, dnsServeExpiredTTL: '3600', dnsDisableFallback: true, dnsDisableFallbackIfMatch: true, dnsParallelQuery: true, dnsUseSystemHosts: true }, { dnsServeStale: true, dnsServeExpiredTTL: 'abc' }, { dnsServeStale: true, dnsServeExpiredTTL: -5 }, { dnsDisableCache: 'true', dnsParallelQuery: 0, dnsUseSystemHosts: 1 }];
  for (const [i, s] of engineOptsInputs.entries()) add(`buildDnsEngineOptions/${i}`, 'buildDnsEngineOptions', [s], ctx.buildDnsEngineOptions(s));
  const targetInputs = ['', '1.1.1.1', '2001:4860:4860::8888', 'dns.google', 'https://dns.google/dns-query', 'https://[2001:4860:4860::8888]/dns-query', 'tls://dns.example.com:853', 'quic+local://223.5.5.5', 'https+local://dns.google/dns-query', 'https://user:pass@dns.example.com:8443/path', 'localdns', 'not a url::', 'https://'];
  for (const [i, a] of targetInputs.entries()) add(`_dnsServerRouteTarget/${i}`, '_dnsServerRouteTarget', [a], ctx._dnsServerRouteTarget(a));
  const outboundDnsInputs = [null, {}, { dnsOutboundDomain: 'localdns, https://one.one.one.one/dns-query, fakedns, 9.9.9.9, 9.9.9.9, 8.8.8.8', dnsSystemResolveOutbound: false }, { dnsOutboundDomain: '8.8.8.8', dnsSystemResolveOutbound: true }, { dnsOutboundDomain: '8.8.8.8' }, { dnsOutboundDomain: ' , ', dnsSystemResolveOutbound: false }];
  for (const [i, s] of outboundDnsInputs.entries()) {
    add(`_buildOutboundDnsServers/${i}`, '_buildOutboundDnsServers', [s], ctx._buildOutboundDnsServers(s));
    add(`_buildOutboundDnsRoutingRules/${i}`, '_buildOutboundDnsRoutingRules', [s], ctx._buildOutboundDnsRoutingRules(s));
  }
  const upstreamInputs = [null, {}, { localDns: true, directDns: '223.5.5.5, localdns, dns-gateway.local, quic+local://223.6.6.6, https://dns.alidns.com/dns-query, tls://1.2.3.4:853', foreignDns: 'localdns, https://dns.google/dns-query, 8.8.8.8, tls://dns.example.com:853, quic+local://223.5.5.5, dns-gateway.local', dnsViaProxy: true }, { localDns: true, directDns: 'localdns', foreignDns: 'localdns, 8.8.8.8', dnsViaProxy: false }, { localDns: false, directDns: '223.5.5.5', foreignDns: '8.8.8.8' }];
  for (const [i, s] of upstreamInputs.entries()) add(`_buildDnsUpstreamRoutingRules/${i}`, '_buildDnsUpstreamRoutingRules', [s], ctx._buildDnsUpstreamRoutingRules(s));

  // Exposed SOCKS inbounds
  const exposeInputs = [null, { exposeSocks: true, exposeSocksPort: '10808' }, { exposeSocks: true, exposeSocksPort: 1024, enableIPv6: true }, { exposeSocks: true, exposeSocksPort: 1234, exposeSocksAuth: true, exposeSocksUser: 'u', exposeSocksPass: 'p' }, { exposeSocks: true, exposeSocksPort: 1234, exposeSocksAuth: true, exposeSocksUser: 'u' }, { exposeSocks: true, exposeSocksPort: 70000 }, { exposeSocks: false, exposeSocksPort: 10808 }, { exposeSocks: true, exposeSocksPort: 'abc' }, { exposeSocks: true, exposeSocksPort: 65535, exposeSocksAuth: 'true', exposeSocksUser: 5, exposeSocksPass: 6 }];
  for (const [i, s] of exposeInputs.entries()) add(`buildExposedSocksInbounds/${i}`, 'buildExposedSocksInbounds', [{ settings: s }], ctx.buildExposedSocksInbounds(s, { enabled: true, destOverride: ['http'], routeOnly: false }));

  // process uid resolution
  const pkgCtx = () => {
    ctx.ksu = { getPackagesInfo(req) { const want = JSON.parse(req); return JSON.stringify([{ packageName: 'com.a', uid: 10123 }, { packageName: 'com.b', uid: 10234 }].filter(p => want.includes(p.packageName))); } };
    ctx.localStorage.setItem('mv_user_uid_cache', JSON.stringify({ 'com.c@10': 1010345 }));
    delete ctx.__mvUserUids; delete ctx.MV_REMOTE;
  };
  const procInputs = [['10001', 'com.a', 'com.b', '__unknown_apps__', 'com.a'], ['com.a@10', 'com.b@0', 'com.c@10', 'com.c@0', 'com.missing@10'], ['__unknown_app__', '-1', '__unknown_apps__'], ['com.missing', 'com.a@2'], ['not valid @ x']];
  for (const [i, toks] of procInputs.entries()) {
    pkgCtx();
    add(`_resolveProcessUids/android/${i}`, '_resolveProcessUids', [toks], ctx._resolveProcessUids(toks));
  }
  pkgCtx(); ctx.MV_REMOTE = { info: { platform: 'pc' } };
  add('_resolveProcessUids/pc', '_resolveProcessUids', [['curl', 'wget', 'curl']], ctx._resolveProcessUids(['curl', 'wget', 'curl']));
  delete ctx.MV_REMOTE; delete ctx.ksu; ctx.localStorage.removeItem('mv_user_uid_cache');

  // custom routing rules raw helper (without node/policy resolution: they map to nothing)
  const rulesInputs = [
    [[{ enabled: true, outboundTag: 'direct', domain: 'a.com, b.com', ip: '1.1.1.1', port: 443, protocol: 'tls', sourceIP: '10.0.0.0/8', sourcePort: '100-200', network: 'tcp', process: 'com.a' }, { enabled: false, outboundTag: 'proxy', domain: 'x' }, { outboundTag: 'block', domain: '' }, { outboundTag: 'proxy', ext: true }, { outboundTag: 'proxy', ext: true }, { outboundTag: 'group:g', domain: 'g.com' }, { outboundTag: 'Node', domain: 'n.com' }], { Node: 'node:Node' }, { g: 'pgb-g' }, { e: 'ext:e' }],
    ['nope', null, null, null],
  ];
  for (const [i, [rules, nodeMap, balMap, extMap]] of rulesInputs.entries()) {
    ctx.ksu = { getPackagesInfo(req) { return JSON.stringify([{ packageName: 'com.a', uid: 10123 }]); } };
    delete ctx.__mvUserUids;
    const extRules = JSON.parse(JSON.stringify(rules || []));
    if (Array.isArray(extRules)) { extRules.forEach(r => { if (r.ext === true) r.outboundTag = 'ext:e'; }); }
    add(`_buildCustomRoutingRules/${i}`, '_buildCustomRoutingRules', [{ routingRules: extRules, nodeTagByRemark: nodeMap, balancerTagById: balMap, extTagByName: extMap }], ctx._buildCustomRoutingRules(extRules, nodeMap, balMap, extMap));
  }
  delete ctx.ksu;

  // decodeBase64 / tryDecodeBase64 / splitDnsList / ip helpers
  for (const [i, s] of ['aGVsbG8=', 'aGVsbG8', 'aGVsbG8-', 'aGVsbG8_', '  aGVs bG8=  ', '', '!!!'].entries()) {
    let r; try { r = ctx.decodeBase64(s); } catch (e) { r = { __error: e.message }; }
    add(`decodeBase64/${i}`, 'decodeBase64', [s], r);
    add(`tryDecodeBase64/${i}`, 'tryDecodeBase64', [s], ctx.tryDecodeBase64(s));
  }
  for (const [i, s] of [' 1.1.1.1 , 8.8.8.8,,  , 2001:db8::1 ', '', null, 'localdns'].entries()) add(`splitDnsList/${i}`, 'splitDnsList', [s], ctx.splitDnsList(s));
  for (const [i, s] of ['1.2.3.4', '255.255.255.255', '256.1.1.1', '01.2.3.4', '1.2.3', '::1', '2001:db8::1', 'fe80::1%wlan0', '::ffff:1.2.3.4', 'gg::1', 'abc', ''].entries()) {
    add(`isIpv4Addr/${i}`, 'isIpv4Addr', [s], ctx.isIpv4Addr(s));
    add(`isIpv6Addr/${i}`, 'isIpv6Addr', [s], ctx.isIpv6Addr(s));
    add(`isIpAddr/${i}`, 'isIpAddr', [s], ctx.isIpAddr(s));
  }
  for (const [i, s] of ['[2001:db8::1]', '2001:db8::1', '[]', '[a]', 'abc', ''].entries()) {
    add(`unwrapIPv6/${i}`, 'unwrapIPv6', [s], ctx.unwrapIPv6(s));
    add(`bracketIPv6/${i}`, 'bracketIPv6', [s], ctx.bracketIPv6(s));
  }
}

// ---------------------------------------------------------------------------
// Reverse conversion goldens
// ---------------------------------------------------------------------------
function buildReverseFixtures() {
  const ctx = makeContext();
  const full = freshSettings(ctx);
  // round-trip: parse a set of URIs, then convert the produced outbound back to a URI.
  const uris = [];
  for (const [id, uri] of CONVERT_CASES) {
    if (['vmess-bad-base64', 'chain-too-few', 'chain-nested', 'chain-empty-hop', 'unsupported', 'empty', 'trojan-xdrive-error', 'ss-missing-at'].includes(id)) continue;
    uris.push([id, uri]);
  }
  for (const [id, uri] of uris) {
    const cfgStr = ctx.convert_uri_to_xray_json(uri, full, false);
    let cfg; try { cfg = JSON.parse(cfgStr); } catch { continue; }
    if (!cfg || cfg.error || !Array.isArray(cfg.outbounds)) continue;
    for (const [idx, ob] of cfg.outbounds.entries()) {
      if (['freedom', 'blackhole', 'dns'].includes(ob.protocol)) continue;
      if (ob.tag !== 'proxy') continue;
      let expected; try { expected = ctx.convert_outbound_to_uri(ob); } catch (e) { expected = 'THROW:' + e.message; }
      fixtures.reverse.push({ id: `${id}/proxy`, outbound: ob, expected });
    }
  }
  // Synthetic outbounds covering reverse branches and edge cases.
  const synth = [
    { protocol: 'vmess', settings: { address: '1.2.3.4', port: 443, id: VLESS_UUID, alterId: 0 }, streamSettings: { network: 'tcp', security: 'tls', tlsSettings: { serverName: 'x.com', alpn: ['h2', 'http/1.1'] }, tcpSettings: { header: { type: 'http', request: { path: ['/a', '/b'], headers: { Host: ['h1.com', 'h2.com'] } } } } } },
    { protocol: 'vmess', settings: { vnext: [{ address: 'vnext.example.com', port: 8443, users: [{ id: VLESS_UUID, alterId: 4 }] }], }, streamSettings: { network: 'ws', security: 'none', wsSettings: { path: '/ws', headers: { Host: 'cdn.example.com' } } } },
    { protocol: 'vmess', settings: { servers: [{ address: 'srv.example.com', port: 80, id: VLESS_UUID, alterId: 0 }] }, streamSettings: { network: 'httpupgrade', httpupgradeSettings: { path: '/hu', host: 'hu.com' } } },
    { protocol: 'vmess', settings: { address: 'a.com', port: 443, id: VLESS_UUID }, streamSettings: { network: 'xhttp', security: 'tls', xhttpSettings: { path: '/x', host: 'x.com', mode: 'packet-up' }, finalmask: { tcp: [{ type: 'f' }], quicParams: { maxIdleTimeout: 20 } }, tlsSettings: { serverName: 's.com', verifyPeerCertByName: 'v.com', echConfigList: 'ECH' } } },
    { protocol: 'vmess', settings: { address: 'a.com', port: 443, id: VLESS_UUID }, streamSettings: { network: 'grpc', grpcSettings: { serviceName: 'svc', multiMode: true }, security: 'tls', tlsSettings: {} } },
    { protocol: 'vmess', settings: { address: 'a.com', port: 443, id: VLESS_UUID }, streamSettings: { network: 'kcp', kcpSettings: { header: { type: 'srtp' }, seed: 'sd' }, security: 'none' } },
    { protocol: 'vmess', settings: { address: 'a.com', port: 443, id: VLESS_UUID }, streamSettings: { network: 'h2', httpSettings: { path: '/h2', host: ['a.com', 'b.com'] }, security: 'tls', tlsSettings: { serverName: 's.com', fingerprint: 'chrome' } } },
    { protocol: 'vmess', settings: { address: 'a.com', port: 443, id: VLESS_UUID }, streamSettings: {} },
    { protocol: 'vless', settings: { address: '2001:db8::1', port: 443, id: VLESS_UUID, flow: 'xtls-rprx-vision', encryption: 'mlkem768x25519plus.native.0rtt.x' }, streamSettings: { network: 'tcp', security: 'tls', tlsSettings: { serverName: 's.com', fingerprint: 'chrome', verifyPeerCertByName: 'v.com', echConfigList: 'ECH', alpn: ['h2'] } } },
    { protocol: 'vless', settings: { vnext: [{ address: 'v.com', port: 8443, users: [{ id: VLESS_UUID, encryption: 'none', flow: '' }] }] }, streamSettings: { network: 'xdrive', security: 'reality', realitySettings: { serverName: 'r.com', fingerprint: 'firefox', publicKey: 'PK', shortId: 'sid', spiderX: '/spx', mldsa65Verify: 'pqv' }, xdriveSettings: { service: 's3', remoteFolder: 'folder', secrets: ['a', 'b'], extra1: 1, nested: { x: true } } } },
    { protocol: 'vless', settings: { address: 'v6.com', port: 443, id: VLESS_UUID }, streamSettings: { network: 'ws', security: 'none', wsSettings: { path: '/ws', host: 'fallback-host.com' }, finalmask: { udp: [{ type: 'salamander', settings: { password: 'x' } }], custom: 'top' } } },
    { protocol: 'vless', settings: { address: 'v.com', port: 443, id: VLESS_UUID }, streamSettings: { network: 'h2', httpSettings: { path: '/p', host: 'single.com' }, security: 'tls', tlsSettings: {} } },
    { protocol: 'vless', settings: { address: 'v.com', port: 443, id: VLESS_UUID }, streamSettings: { network: 'grpc', grpcSettings: { serviceName: 'grpcsvc', multiMode: false, authority: 'auth.com' }, security: 'tls', tlsSettings: {} } },
    { protocol: 'vless', settings: { address: 'v.com', port: 443, id: VLESS_UUID }, streamSettings: { network: 'kcp', kcpSettings: { header: { type: 'wechat-video' }, seed: 'seed' }, security: 'none' } },
    { protocol: 'vless', settings: { address: 'v.com', port: 80, id: VLESS_UUID }, streamSettings: { network: 'tcp', security: 'none', tcpSettings: { header: { type: 'http', request: { path: ['/a', '/b'], headers: { Host: ['h1.com', 'h2.com'] } } } } } },
    { protocol: 'vless', settings: { address: 'v.com', port: 80, id: VLESS_UUID }, streamSettings: { network: 'tcp', security: 'none', tcpSettings: { header: { type: 'none' } } } },
    { protocol: 'vless', settings: { address: 'v.com', port: 443, id: VLESS_UUID }, streamSettings: { network: 'httpupgrade', httpupgradeSettings: { path: '/hu', host: 'hu.com' }, security: 'none' } },
    { protocol: 'trojan', settings: { servers: [{ address: 't.com', port: 443, password: 'p@ss word' }] }, streamSettings: { network: 'ws', security: 'tls', tlsSettings: { serverName: 't.com', alpn: ['h2'] }, wsSettings: { path: '/t', headers: { Host: 't.com' } } } },
    { protocol: 'shadowsocks', settings: { servers: [{ address: '2001:db8::5', port: 8388, method: 'aes-256-gcm', password: 'p@ss' }] }, streamSettings: { network: 'tcp', security: 'none' } },
    { protocol: 'shadowsocks', settings: { servers: [{ address: 'ss.com', port: 443, method: 'chacha20-poly1305', password: 'pw' }] }, streamSettings: { network: 'quic', security: 'tls', tlsSettings: { serverName: 'ss.com' } } },
    { protocol: 'shadowsocks', settings: { servers: [{ address: 'ss.com', port: 443, method: 'chacha20-poly1305', password: 'pw' }] }, streamSettings: { network: 'quic', security: 'none' } },
    { protocol: 'shadowsocks', settings: { servers: [{ address: 'ss.com', port: 443, method: 'aes-128-gcm', password: 'pw' }] }, streamSettings: { network: 'grpc', security: 'reality', grpcSettings: { serviceName: 'g', multiMode: true, authority: 'a' }, realitySettings: { serverName: 'r', fingerprint: 'chrome', publicKey: 'pk', shortId: 's', spiderX: '/', mldsa65Verify: 'v' }, finalmask: { tcp: [{ a: 1 }] } } },
    { protocol: 'wireguard', settings: { secretKey: 'a+b/c=', peers: [{ endpoint: '[2001:db8::1]:51820', publicKey: 'p+b/c=', preSharedKey: 'psk+1=' }], address: ['10.0.0.2/32', 'fd00::2/128'], mtu: 1280, reserved: [1, 2, 3], dns: ['1.1.1.1', '8.8.8.8'] }, streamSettings: {} },
    { protocol: 'wireguard', settings: { secretKey: 'key', peers: [{ endpoint: 'wg.com:51820', publicKey: 'pk' }] }, streamSettings: {} },
    { protocol: 'wireguard', settings: { secretKey: 'key', peers: [], dns: '9.9.9.9' }, streamSettings: {} },
    { protocol: 'hysteria', settings: { version: 2, address: 'hy.com', port: 443 }, streamSettings: { network: 'hysteria', security: 'tls', tlsSettings: { serverName: 'hy.com', alpn: ['h3'], allowInsecure: true, echConfigList: 'E', pinnedPeerCertSha256: 'P' }, hysteriaSettings: { version: 2, auth: 'au:th', udpIdleTimeout: 45 }, finalmask: { udp: [{ type: 'salamander', settings: { password: 'pw', packetSize: '600-1200' } }, { type: 'udphop', settings: { remotePorts: '20000-30000', interval: '30' } }], quicParams: { congestion: 'brutal', brutalDown: '100 mbps', brutalUp: '50 mbps', maxIdleTimeout: 10 } } } },
    { protocol: 'hysteria', settings: { address: '2001:db8::9', port: 8443 }, streamSettings: { tlsSettings: {}, hysteriaSettings: {}, udpmasks: [{ type: 'salamander', settings: { password: 'legacy' } }], udpIdleTimeout: 30 } },
    { protocol: 'hysteria2', settings: { address: 'hy.com', port: 443 }, streamSettings: { network: 'hysteria', security: 'tls', tlsSettings: { allowInsecure: false }, hysteriaSettings: { auth: '', up: '10 mbps', down: '20 mbps', udphop: { port: '1000-2000', interval: '15' } } } },
    { protocol: 'masque', settings: { address: 'mq.com', port: 443, remoteDNS: ['1.1.1.1', '8.8.8.8'] }, streamSettings: { network: 'masque', security: 'tls', tlsSettings: { serverName: 'mq.com', alpn: ['h3'], allowInsecure: false, fingerprint: 'chrome', pinnedPeerCertSha256: 'PIN', verifyPeerCertByName: 'vcn' }, masqueSettings: { host: 'front.com', path: '/mq', headers: { 'X-A': '1' }, warp: { privateKey: 'priv+key=', publicKey: 'pub+key=', address: ['172.16.0.2/32', 'fd00::3/128'] } }, finalmask: { tcp: [{ x: 1 }] } } },
    { protocol: 'masque', settings: { address: 'mq.com', port: 443 }, streamSettings: { tlsSettings: { alpn: [] }, masqueSettings: { user: 'u', pass: 'p' } } },
    { protocol: 'masque', settings: { address: 'mq.com', port: 443 }, streamSettings: { tlsSettings: {}, masqueSettings: { headers: {}, warp: { privateKey: '' } } } },
    { protocol: 'socks', settings: { servers: [{ address: '1.2.3.4', port: 1080, users: [{ user: 'u', pass: 'p@ss' }] }] }, streamSettings: {} },
    { protocol: 'socks', settings: { servers: [{ address: '2001:db8::7', port: 1080 }] }, streamSettings: {} },
    { protocol: 'http', settings: { servers: [{ address: 'h.com', port: 8080, users: [{ user: 'u', pass: 'p' }] }] }, streamSettings: {} },
    { protocol: 'http', settings: { servers: [{ address: 'h.com', port: 443 }] }, streamSettings: { security: 'tls' } },
    { protocol: 'hysteria', settings: { address: 'bad.example', port: 443 }, streamSettings: { udpIdleTimeout: 'oops', hysteriaSettings: { auth: 'a' } } },
    { protocol: 'unknown', settings: {}, streamSettings: {} },
    { protocol: 'vless', settings: {}, streamSettings: {} },
  ];
  for (const [i, ob] of synth.entries()) {
    let expected; try { expected = ctx.convert_outbound_to_uri(ob); } catch (e) { expected = 'THROW:' + e.message; }
    fixtures.reverse.push({ id: `synth/${i}`, outbound: ob, expected });
  }
}

// ---------------------------------------------------------------------------
// Chain conversion goldens
// ---------------------------------------------------------------------------
function buildChainFixtures() {
  const ctx = makeContext();
  const full = freshSettings(ctx);
  const base = { loglevel: 'none', sniffing: true, localDns: false };
  const hopVless = (n) => `vless://${VLESS_UUID}@h${n}.example.com:443?security=tls&type=ws&path=%2Fh${n}#H${n}`;
  const hopTrojan = 'trojan://pw@exit.example.com:443?security=tls&sni=exit.example.com#Exit';
  const hopSocks = 'socks://user:pass@sock.example.com:1080#S';
  const hopVmess = VMESS({ add: 'vm.example.com', net: 'ws', path: '/vm', host: 'vm.example.com' });
  const hopHttp = 'http://u:p@proxy.example.com:8080#HTTP';
  const cases = [
    ['two', [hopVless(1), hopTrojan]],
    ['three', [hopVless(1), hopVmess, hopTrojan]],
    ['legacy-two', [hopVless(1), hopSocks]],
    ['five-mixed', [hopVless(1), hopSocks, hopVmess, hopHttp, hopTrojan]],
    ['sixteen', Array.from({ length: 16 }, (_, i) => hopVless(i + 1))],
    ['seventeen', Array.from({ length: 17 }, (_, i) => hopVless(i + 1))],
    ['one', [hopVless(1)]],
    ['zero', []],
    ['empty-hop', [hopVless(1), '   ']],
    ['chain-hop', [hopVless(1), 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([hopVless(2), hopVless(3)]))]],
    ['invalid-hop', [hopVless(1), 'foo://bar']],
    ['bad-vmess-hop', [hopVless(1), 'vmess://!!!']],
    ['hop-leading-trailing-space', ['  ' + hopVless(1) + '  ', '\t' + hopSocks + '\n']],
  ];
  for (const [id, hops] of cases) {
    for (const [sname, settings] of [['none', null], ['full', full], ['base', base]]) {
      for (const isNonRoot of [false, true]) {
        if (sname !== 'base' && isNonRoot) continue;
        const opts = { isNonRoot, socks: ['127.0.0.1', 23456] };
        evalIn(ctx, 'delete globalThis.hostsFileText; delete globalThis.MV_REMOTE; delete ctxksu;');
        if (opts.socks) evalIn(ctx, `SOCKS_TEST_ADDR = "127.0.0.1"; SOCKS_TEST_PORT = 23456;`);
        const expected = ctx.convert_chain_hops_to_xray_json(hops, settings, isNonRoot);
        fixtures.convertChain.push({ id: `${id}/${sname}${isNonRoot ? '/nonroot' : ''}`, hops, settings, isNonRoot, opts, expected });
      }
    }
  }
  // 2-hop legacy function
  const two = [hopVless(1), hopSocks];
  fixtures.convertChain.push({ id: 'convert_chain_uris/two', fn: 'convert_chain_uris_to_xray_json', hops: two, settings: null, isNonRoot: false, opts: {}, expected: ctx.convert_chain_uris_to_xray_json(two[0], two[1], null, false) });
}

buildConvertFixtures();
buildChainFixtures();
buildHelperFixtures();
buildReverseFixtures();

fs.writeFileSync(path.join(outDir, 'oracle.json'), JSON.stringify({ source: 'helper.js@v7.1.6', fixtures }, null, 1), 'utf8');
const counts = Object.fromEntries(Object.entries(fixtures).map(([k, v]) => [k, v.length]));
console.log('wrote oracle.json', counts, fs.statSync(path.join(outDir, 'oracle.json')).size, 'bytes');
