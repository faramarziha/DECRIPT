function safeJsonParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function b64ToBytes(input) {
  const normalized = input.trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(normalized + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function bytesToUtf8(bytes) {
  try {
    return new TextDecoder().decode(bytes);
  } catch {
    return '';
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

function parseNPVTContainer(rawInput) {
  const raw = rawInput.trim();
  if (!raw.toUpperCase().startsWith('NPVT1')) return null;

  const body = raw.replace(/^NPVT1\s*/i, '');
  const chunks = body.split(',').map((s) => s.trim()).filter(Boolean);
  if (chunks.length < 2) {
    return { detected: true, error: 'فرمت NPVT1 ناقص است (بخش‌های رمز شده کم است).' };
  }

  try {
    const decoded = chunks.map((chunk) => b64ToBytes(chunk));
    return {
      detected: true,
      chunks,
      decoded,
      salt: decoded[0],
      ciphertext: decoded[1],
      tagOrExtra: decoded[2] || null,
      error: null,
    };
  } catch {
    return { detected: true, error: 'کدگذاری Base64 در NPVT1 معتبر نیست.' };
  }
}

async function deriveAesKey(passphrase, salt, mode) {
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey('raw', encoder.encode(passphrase), { name: 'PBKDF2' }, false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' },
    keyMaterial,
    { name: mode, length: 256 },
    false,
    ['decrypt']
  );
}

async function tryDecryptNPVT(npvt, passphrase) {
  if (!npvt?.ciphertext || !passphrase) return null;
  const attempts = [];

  const ivCandidates = [];
  if (npvt.salt?.length >= 12) ivCandidates.push(npvt.salt.slice(0, 12));
  if (npvt.salt?.length >= 16) ivCandidates.push(npvt.salt.slice(0, 16));
  if (npvt.ciphertext?.length >= 12) ivCandidates.push(npvt.ciphertext.slice(0, 12));
  if (npvt.ciphertext?.length >= 16) ivCandidates.push(npvt.ciphertext.slice(0, 16));

  for (const iv of ivCandidates) {
    for (const mode of ['AES-GCM', 'AES-CBC']) {
      try {
        const key = await deriveAesKey(passphrase, npvt.salt || new Uint8Array(16), mode);
        let cipherBytes = npvt.ciphertext;
        if (mode === 'AES-GCM' && npvt.tagOrExtra?.length) {
          const merged = new Uint8Array(npvt.ciphertext.length + npvt.tagOrExtra.length);
          merged.set(npvt.ciphertext, 0);
          merged.set(npvt.tagOrExtra, npvt.ciphertext.length);
          cipherBytes = merged;
        }

        const plainBuffer = await crypto.subtle.decrypt({ name: mode, iv }, key, cipherBytes);
        const text = bytesToUtf8(new Uint8Array(plainBuffer));
        attempts.push({ mode, ivLen: iv.length, success: true, text });
        if (/[\{\}\[\]:,]/.test(text)) return text;
      } catch {
        attempts.push({ mode, ivLen: iv.length, success: false });
      }
    }
  }

  return null;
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

async function render() {
  const input = document.getElementById('npvtInput').value;
  const passphrase = document.getElementById('passphraseInput').value;
  const summaryOutput = document.getElementById('summaryOutput');
  const v2rayOutput = document.getElementById('v2rayOutput');
  const status = document.getElementById('status');

  let workingInput = input;
  const npvt = parseNPVTContainer(input);

  if (npvt?.detected && !npvt.error) {
    const decrypted = await tryDecryptNPVT(npvt, passphrase);
    if (decrypted) {
      workingInput = decrypted;
    }
  }

  const fields = extractCoreFields(workingInput);
  const v2 = buildV2RayConfig(fields);

  const summary = {
    detectedProtocol: fields.protocol || 'نامشخص',
    detectedMethod: fields.method || 'نامشخص',
    detectedIPorHost: fields.ip || 'نامشخص',
    detectedSNI: fields.sni || 'نامشخص',
    detectedPort: fields.port || 'نامشخص',
    npvtContainer: npvt?.detected
      ? {
          chunks: npvt.chunks?.length || 0,
          chunkSizes: npvt.decoded?.map((x) => x.length) || [],
          decrypted: Boolean(workingInput !== input),
        }
      : null,
    note: 'برای NPVT1 رمزنگاری‌شده، پسورد/کلید صحیح لازم است. بدون کلید فقط ساختار کانتینر گزارش می‌شود.',
  };

  summaryOutput.textContent = JSON.stringify(summary, null, 2);

  if (npvt?.detected && npvt.error) {
    v2rayOutput.textContent = npvt.error;
    status.className = 'status bad';
    status.textContent = 'NPVT1 شناسایی شد ولی ساختار آن خراب است.';
    return;
  }

  if (v2) {
    v2rayOutput.textContent = JSON.stringify(v2, null, 2);
    status.className = 'status ok';
    status.textContent = 'تبدیل موفق بود. لطفاً قبل از استفاده نهایی، خروجی را با سورس اصلی خودتان تطبیق دهید.';
  } else if (npvt?.detected && !passphrase) {
    v2rayOutput.textContent = 'این ورودی از نوع NPVT1 رمزنگاری‌شده است. برای دیکریپت، پسورد/کلید را وارد کنید.';
    status.className = 'status warn';
    status.textContent = 'فرمت معتبر NPVT1 شناسایی شد اما بدون کلید قابل تبدیل نیست.';
  } else if (npvt?.detected && passphrase) {
    v2rayOutput.textContent = 'تلاش برای دیکریپت انجام شد اما خروجی قابل‌تبدیل پیدا نشد. احتمالاً الگوریتم/کلید اختصاصی است.';
    status.className = 'status warn';
    status.textContent = 'NPVT1 معتبر است ولی دیکریپت با کلید فعلی موفق نبود.';
  } else if (fields.ip || fields.sni || fields.method) {
    v2rayOutput.textContent = 'برای این ورودی نتوانستم یک خروجی معتبر V2Ray بسازم، اما فیلدهای کلیدی استخراج شدند.';
    status.className = 'status warn';
    status.textContent = 'خروجی ناقص: فقط IP/SNI/Method شناسایی شد.';
  } else {
    v2rayOutput.textContent = 'هیچ داده قابل‌تحلیلی پیدا نشد.';
    status.className = 'status bad';
    status.textContent = 'فرمت ورودی تشخیص داده نشد. کانفیگ کامل را وارد کنید.';
  }
}

function fillSample() {
  const sample = `NPVT1
Wy2n0pibIMjFrNOaVFOXqeI=,TMj7jRusfhPB2IvKzf3HwzO2oioWABc5J2OOqhz17oU=,G8jMa0JtNxg/leZX175dL7TXVB5RVUWFJybt6GRUwXQ=`;

  document.getElementById('npvtInput').value = sample;
  document.getElementById('passphraseInput').value = '';
}

document.getElementById('analyzeBtn').addEventListener('click', () => {
  render();
});
document.getElementById('sampleBtn').addEventListener('click', fillSample);
