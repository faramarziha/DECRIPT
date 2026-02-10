function safeJsonParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function maybeBase64Decode(input) {
  const cleaned = input.trim().replace(/^npvt:\/\//i, '').replace(/\s+/g, '');
  if (!cleaned || cleaned.length < 10) return null;

  const candidates = [cleaned, cleaned.replace(/-/g, '+').replace(/_/g, '/')];
  for (const item of candidates) {
    const pad = '='.repeat((4 - (item.length % 4)) % 4);
    const value = item + pad;
    try {
      const decoded = atob(value);
      if (/[\{\}\[\]:,]/.test(decoded)) return decoded;
    } catch {
      // ignore
    }
  }
  return null;
}

function parseKeyValueBlocks(text) {
  const result = {};
  const lines = text.split(/\r?\n/);
  for (const lineRaw of lines) {
    const line = lineRaw.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/[:=]/);
    if (parts.length < 2) continue;
    const key = parts.shift().trim().toLowerCase();
    const value = parts.join(':').trim();
    if (key && value) result[key] = value;
  }
  return result;
}

function parseUri(queryLike) {
  try {
    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(queryLike);
    if (!hasScheme) return null;
    const u = new URL(queryLike);
    const out = {};
    out.protocol = u.protocol.replace(':', '');
    out.address = u.hostname;
    if (u.port) out.port = u.port;
    if (u.username) out.uuid = decodeURIComponent(u.username);
    if (u.password) out.password = decodeURIComponent(u.password);
    u.searchParams.forEach((v, k) => {
      out[k.toLowerCase()] = v;
    });
    if (u.hash) out.remark = decodeURIComponent(u.hash.replace(/^#/, ''));
    return out;
  } catch {
    return null;
  }
}

function extractCoreFields(rawInput) {
  const base = {
    method: null,
    ip: null,
    sni: null,
    port: null,
    uuid: null,
    password: null,
    protocol: null,
    network: null,
    security: null,
    host: null,
    path: null,
    rawParsed: null,
  };

  const raw = rawInput.trim();
  if (!raw) return base;

  const uriParsed = parseUri(raw);
  const decoded = maybeBase64Decode(raw);
  const asJson = safeJsonParse(raw) || safeJsonParse(decoded || '');
  const asKv = parseKeyValueBlocks(raw);
  const merged = { ...(uriParsed || {}), ...(asKv || {}), ...(asJson || {}) };

  const pick = (...keys) => {
    for (const key of keys) {
      if (merged[key] !== undefined && merged[key] !== null && merged[key] !== '') return merged[key];
      const lower = merged[key?.toLowerCase?.()];
      if (lower !== undefined && lower !== null && lower !== '') return lower;
    }
    return null;
  };

  const method = pick('method', 'cipher', 'encryption', 'type');
  const address = pick('ip', 'address', 'add', 'server', 'host', 'remote_host');
  const sni = pick('sni', 'server_name', 'peer', 'servername');

  return {
    ...base,
    method,
    ip: address,
    sni,
    port: pick('port'),
    uuid: pick('id', 'uuid', 'user', 'username'),
    password: pick('password', 'pass', 'pwd'),
    protocol: pick('protocol', 'proto') || (uriParsed ? uriParsed.protocol : null),
    network: pick('network', 'net', 'type'),
    security: pick('security', 'tls', 'flow'),
    host: pick('host', 'http_host', 'ws_host'),
    path: pick('path', 'ws_path'),
    rawParsed: merged,
  };
}

function buildV2RayConfig(fields) {
  const protocol = (fields.protocol || '').toLowerCase();
  const port = Number(fields.port || 443);
  const address = fields.ip || '';
  const commonStream = {
    network: fields.network || 'tcp',
    security: fields.sni || fields.security ? 'tls' : 'none',
    tlsSettings: fields.sni ? { serverName: fields.sni, allowInsecure: false } : undefined,
  };

  if (!address) return null;

  if (protocol.includes('vmess') || fields.uuid) {
    return {
      outbounds: [
        {
          protocol: 'vmess',
          settings: {
            vnext: [
              {
                address,
                port,
                users: [{ id: fields.uuid || '00000000-0000-0000-0000-000000000000', alterId: 0, security: 'auto' }],
              },
            ],
          },
          streamSettings: commonStream,
        },
      ],
    };
  }

  if (protocol.includes('vless')) {
    return {
      outbounds: [
        {
          protocol: 'vless',
          settings: {
            vnext: [
              {
                address,
                port,
                users: [{ id: fields.uuid || '', encryption: 'none' }],
              },
            ],
          },
          streamSettings: commonStream,
        },
      ],
    };
  }

  if (protocol.includes('trojan') || fields.password) {
    return {
      outbounds: [
        {
          protocol: 'trojan',
          settings: { servers: [{ address, port, password: fields.password || '' }] },
          streamSettings: commonStream,
        },
      ],
    };
  }

  if (protocol.includes('ss') || fields.method) {
    return {
      outbounds: [
        {
          protocol: 'shadowsocks',
          settings: {
            servers: [
              {
                address,
                port,
                method: fields.method || 'aes-256-gcm',
                password: fields.password || '',
              },
            ],
          },
        },
      ],
    };
  }

  return null;
}

function render() {
  const input = document.getElementById('npvtInput').value;
  const summaryOutput = document.getElementById('summaryOutput');
  const v2rayOutput = document.getElementById('v2rayOutput');
  const status = document.getElementById('status');

  const fields = extractCoreFields(input);
  const v2 = buildV2RayConfig(fields);

  const summary = {
    detectedProtocol: fields.protocol || 'نامشخص',
    detectedMethod: fields.method || 'نامشخص',
    detectedIPorHost: fields.ip || 'نامشخص',
    detectedSNI: fields.sni || 'نامشخص',
    detectedPort: fields.port || 'نامشخص',
    note:
      'اگر خروجی دقیق نبود، فرمت NPVT ممکن است اختصاصی/رمزگذاری‌شده باشد. در این حالت حداقل فیلدهای قابل شناسایی نشان داده می‌شود.',
  };

  summaryOutput.textContent = JSON.stringify(summary, null, 2);

  if (v2) {
    v2rayOutput.textContent = JSON.stringify(v2, null, 2);
    status.className = 'status ok';
    status.textContent = 'تبدیل موفق بود. لطفاً قبل از استفاده نهایی، خروجی را با سورس اصلی خودتان تطبیق دهید.';
  } else if (fields.ip || fields.sni || fields.method) {
    v2rayOutput.textContent = 'برای این ورودی نتوانستم یک خروجی معتبر V2Ray بسازم، اما فیلدهای کلیدی استخراج شدند.';
    status.className = 'status warn';
    status.textContent = 'خروجی ناقص: فقط IP/SNI/Method شناسایی شد.';
  } else {
    v2rayOutput.textContent = 'هیچ داده قابل‌تحلیلی پیدا نشد.';
    status.className = 'status bad';
    status.textContent = 'فرمت NPVT تشخیص داده نشد. کانفیگ کامل را وارد کنید.';
  }
}

function fillSample() {
  const sample = {
    protocol: 'vmess',
    address: 'example.com',
    port: 443,
    id: '11111111-2222-3333-4444-555555555555',
    net: 'ws',
    path: '/ws',
    sni: 'cdn.example.com',
    tls: 'tls',
  };

  document.getElementById('npvtInput').value = JSON.stringify(sample, null, 2);
  render();
}

document.getElementById('analyzeBtn').addEventListener('click', render);
document.getElementById('sampleBtn').addEventListener('click', fillSample);
