#!/usr/bin/env node
/* global Buffer, TextDecoder, process */
/**
 * Verificador do catálogo de suplementos. Lê o pacote `.zip`/`.hestiapkg` como bytes, com limites, NUNCA executa nem
 * importa o código do pacote e NUNCA usa a rede. Valida o anexo com as mesmas regras do programa, recusa binários e
 * `.wasm`, lista permissões e usos sensíveis, calcula SHA-256 e gera a ficha e o `catalogo.json`.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { inflateRawSync } from 'node:zlib';

const REPO_RAW = 'https://raw.githubusercontent.com/engdennylsonsantos-cloud/Hestia-suplementos/main/';
const LIMITS = { maxPkg: 16 * 1024 * 1024, maxFile: 8 * 1024 * 1024, maxTotal: 16 * 1024 * 1024, maxFiles: 200, maxRatio: 100, maxManifest: 256 * 1024, maxImage: 500 * 1024, maxDesc: 200 };
const ALLOWED_EXT = new Set(['json', 'js', 'mjs', 'svg', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'html', 'css', 'md', 'txt']);
const BIN_EXT = new Set(['exe', 'dll', 'so', 'dylib', 'bat', 'cmd', 'sh', 'msi', 'app', 'bin', 'class', 'jar', 'pyc', 'o', 'a', 'lib']);
const FREE_LICENSES = new Set(['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'MPL-2.0', 'Unlicense', 'CC0-1.0', 'Zlib', 'GPL-2.0-only', 'GPL-3.0-only', 'LGPL-2.1-only', 'LGPL-3.0-only', 'AGPL-3.0-only']);
const ID_RE = /^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$/;
const SEMVER_RE = /^\d{1,6}\.\d{1,6}\.\d{1,6}(-[0-9A-Za-z.-]{1,20})?$/;
const CAPS = new Set([
  'scene.read', 'camera.read', 'events.subscribe', 'camera.write', 'overrides.write',
  'model.read', 'model.write', 'plugindata.rw', 'ui.commands', 'ui.ribbon', 'ui.panels', 'ui.dialogs', 'ui.tools',
  'io.import', 'io.export', 'checks.run', 'content.families', 'content.materials', 'content.schedules',
  'actions.model', 'actions.project', 'actions.docs', 'actions.content', 'actions.contribute', 'view.capture',
  'session.own', 'net.fetch', 'io.file', 'events.model', 'jobs.run', 'ui.webview', 'geometry.query',
  'geometry.kernel', 'view.overlay',
]);
const REQUIRES = {
  'camera.write': ['camera.read'], 'overrides.write': ['scene.read'], 'model.write': ['model.read'],
  'ui.ribbon': ['ui.commands'], 'ui.tools': ['model.write'], 'io.import': ['model.write'], 'io.export': ['model.read'],
  'checks.run': ['model.read'], 'content.schedules': ['model.read'], 'actions.model': ['model.read'],
  'actions.project': ['model.read'], 'actions.docs': ['model.read'], 'actions.content': ['model.read'],
  'actions.contribute': ['model.read'], 'events.model': ['model.read'], 'ui.webview': ['ui.panels'],
  'geometry.query': ['model.read'], 'geometry.kernel': ['geometry.query'], 'view.overlay': ['model.read'],
};
const FETCH_ALLOWED_HOSTS = new Set([]);
const RISK_PATTERNS = [
  { label: 'eval', re: /\beval\s*\(/ },
  { label: 'new Function', re: /\bnew\s+Function\s*\(/ },
  { label: 'importScripts', re: /\bimportScripts\b/ },
  { label: 'XMLHttpRequest', re: /\bXMLHttpRequest\b/ },
  { label: 'WebSocket', re: /\bWebSocket\b/ },
];
const FORBIDDEN = {
  declarative: ['scene.read', 'camera.read', 'camera.write', 'overrides.write', 'model.write', 'ui.tools', 'io.import', 'net.fetch', 'actions.model', 'actions.project', 'actions.docs', 'actions.content', 'actions.contribute', 'view.capture', 'session.own', 'io.file', 'events.model', 'jobs.run', 'ui.webview', 'geometry.query', 'geometry.kernel', 'view.overlay'],
  script: ['camera.read', 'camera.write', 'overrides.write', 'net.fetch'],
  external: ['net.fetch'],
};
const SENSITIVE = {
  'model.write': 'Altera o modelo do projeto (uma ação = um passo de desfazer)',
  'io.import': 'Importa arquivos escolhidos pelo usuário',
  'io.file': 'Lê e grava arquivos escolhidos pelo usuário',
  'events.model': 'Reage a eventos do modelo e pode propor alterações',
  'ui.webview': 'Abre painel web em sandbox',
  'ui.tools': 'Oferece ferramenta interativa de desenho',
  'geometry.kernel': 'Executa operações de geometria (booleanas, offset, fillet)',
  'actions.model': 'Executa ações de modelagem', 'actions.project': 'Executa ações de projeto',
  'actions.docs': 'Executa ações de documentação', 'actions.content': 'Executa ações de conteúdo',
  'actions.contribute': 'Publica ações próprias no catálogo do host', 'view.capture': 'Captura imagens das vistas',
  'session.own': 'Abre sessões próprias', 'net.fetch': 'Acesso à rede (reservado)',
  'checks.run': 'Registra verificações e publica avisos', 'content.families': 'Contribui famílias e tipos',
  'content.materials': 'Contribui materiais', 'content.schedules': 'Contribui quantitativos e tabelas',
};

class VerificacaoErro extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}
const err = (code, message) => { throw new VerificacaoErro(code, message); };
const isObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

// ---- ZIP com limites (sem ZIP64, sem criptografia, sem link simbólico, sem travessia) ----
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();
function crc32(data) {
  let c = 0xffffffff;
  for (const b of data) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
const RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i;
function safePath(name) {
  if (name === '' || name.length > 240) return null;
  if (name.startsWith('/') || name.includes('\\') || /^[a-zA-Z]:/.test(name)) return null;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(name)) return null;
  const parts = name.split('/');
  for (let i = 0; i < parts.length; i += 1) {
    const p = parts[i];
    if (p === '..' || p === '.') return null;
    if (p === '' && i !== parts.length - 1) return null;
    if (p !== '' && RESERVED.test(p)) return null;
  }
  return name;
}
function readZip(buf) {
  if (buf.length > LIMITS.maxPkg) err('too_big_pkg', 'pacote acima de 16 MiB');
  let eocd = -1;
  const stop = Math.max(0, buf.length - 22 - 0xffff);
  for (let i = buf.length - 22; i >= stop; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) err('not_zip', 'não é um arquivo ZIP');
  const count = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdAt = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || cdSize === 0xffffffff || cdAt === 0xffffffff) err('zip64', 'ZIP64 não suportado');
  if (count > LIMITS.maxFiles) err('too_many_files', `mais de ${LIMITS.maxFiles} arquivos`);
  if (cdAt + cdSize > eocd) err('corrupt', 'diretório central fora do arquivo');
  const decoder = new TextDecoder('utf-8', { fatal: false });
  const central = [];
  const seen = new Set();
  let at = cdAt;
  let total = 0;
  for (let i = 0; i < count; i += 1) {
    if (at + 46 > buf.length || buf.readUInt32LE(at) !== 0x02014b50) err('corrupt', 'diretório central inválido');
    const flags = buf.readUInt16LE(at + 8);
    const method = buf.readUInt16LE(at + 10);
    const crc = buf.readUInt32LE(at + 16);
    const csize = buf.readUInt32LE(at + 20);
    const usize = buf.readUInt32LE(at + 24);
    const nameLen = buf.readUInt16LE(at + 28);
    const extraLen = buf.readUInt16LE(at + 30);
    const commentLen = buf.readUInt16LE(at + 32);
    const attrs = buf.readUInt32LE(at + 38);
    const localAt = buf.readUInt32LE(at + 42);
    if (at + 46 + nameLen + extraLen + commentLen > buf.length) err('corrupt', 'entrada truncada');
    const rawName = decoder.decode(buf.subarray(at + 46, at + 46 + nameLen));
    at += 46 + nameLen + extraLen + commentLen;
    if (flags & 1 || flags & 0x40) err('encrypted', 'arquivo cifrado não é aceito');
    if (csize === 0xffffffff || usize === 0xffffffff) err('zip64', 'ZIP64 não suportado');
    const safe = safePath(rawName);
    if (safe === null) err('bad_path', `caminho inválido: ${rawName.slice(0, 80)}`);
    if (((attrs >>> 16) & 0xf000) === 0xa000) err('bad_path', `link não permitido: ${safe}`);
    if (safe.endsWith('/')) continue;
    if (method !== 0 && method !== 8) err('method', `método ${method} não suportado: ${safe}`);
    if (seen.has(safe)) err('duplicate', `caminho repetido: ${safe}`);
    seen.add(safe);
    if (usize > LIMITS.maxFile) err('too_big_file', `arquivo grande demais: ${safe}`);
    if (usize > 0 && usize / Math.max(csize, 1) > LIMITS.maxRatio) err('ratio', `razão de compressão acima de ${LIMITS.maxRatio}:1: ${safe}`);
    total += usize;
    if (total > LIMITS.maxTotal) err('too_big_total', 'conteúdo descompactado grande demais');
    central.push({ path: safe, method, crc, csize, usize, localAt });
  }
  const out = [];
  let totalCompressed = 0;
  let totalReal = 0;
  for (const e of central) {
    if (e.localAt + 30 > buf.length || buf.readUInt32LE(e.localAt) !== 0x04034b50) err('corrupt', `cabeçalho local inválido: ${e.path}`);
    const start = e.localAt + 30 + buf.readUInt16LE(e.localAt + 26) + buf.readUInt16LE(e.localAt + 28);
    if (start + e.csize > buf.length) err('corrupt', `dados truncados: ${e.path}`);
    const raw = buf.subarray(start, start + e.csize);
    let data;
    if (e.method === 0) data = Buffer.from(raw);
    else {
      try {
        data = inflateRawSync(raw, { maxOutputLength: Math.min(LIMITS.maxFile, e.usize + 1) });
      } catch {
        err('ratio', `descompressão excedeu o tamanho declarado: ${e.path}`);
      }
    }
    if (data.length !== e.usize) err('corrupt', `tamanho diferente do declarado: ${e.path}`);
    if (crc32(data) !== e.crc) err('crc', `CRC inválido: ${e.path}`);
    totalCompressed += e.csize;
    totalReal += data.length;
    if (totalReal > LIMITS.maxTotal) err('too_big_total', 'conteúdo descompactado grande demais');
    out.push({ path: e.path, data });
  }
  if (totalReal > 0 && totalReal / Math.max(totalCompressed, 1) > LIMITS.maxRatio) err('ratio', `razão de compressão total acima de ${LIMITS.maxRatio}:1`);
  return out;
}

// ---- manifesto (mesmas regras do programa, sem executar nada) ----
function parseVersion(s) {
  const m = typeof s === 'string' ? /^(\d{1,4})\.(\d{1,4})$/.exec(s) : null;
  return m ? { major: Number(m[1]), minor: Number(m[2]) } : null;
}
function plain(v, max, field) {
  if (typeof v !== 'string') err('manifest_field', `campo "${field}" ausente ou inválido`);
  const t = v.trim();
  if (t === '' || t.length > max) err('manifest_field', `campo "${field}" ausente ou inválido`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(t)) err('manifest_field', `campo "${field}" com caractere de controle`);
  return t;
}
function validateManifest(raw) {
  if (!isObj(raw)) err('manifest_json', 'manifest.json deve ser um objeto');
  let size = 0;
  try { size = JSON.stringify(raw).length; } catch { err('manifest_json', 'manifest.json inválido'); }
  if (size > LIMITS.maxManifest) err('manifest_big', 'manifest.json acima de 256 KiB');
  if (raw.manifestVersion === undefined) {
    const id = plain(raw.id, 100, 'id');
    if (!ID_RE.test(id)) err('manifest_field', 'id fora do padrão reverso-DNS minúsculo');
    const name = plain(raw.name, 80, 'name');
    const version = plain(raw.version, 40, 'version');
    const api = typeof raw.hestiaApi === 'string' ? parseVersion(raw.hestiaApi) : null;
    if (!api || api.major !== 1 || api.minor > 0) err('bad_api_version', 'hestiaApi deve ser 1.0');
    if (!['renderer', 'exporter', 'analysis'].includes(raw.kind)) err('manifest_field', 'kind inválido');
    if (!Array.isArray(raw.capabilities) || raw.capabilities.some((c) => !['scene.read', 'camera.read', 'events.subscribe', 'camera.write', 'overrides.write'].includes(c))) err('unknown_capability', 'capabilities inválidas');
    if (raw.description !== undefined && (typeof raw.description !== 'string' || raw.description.length > 400)) err('manifest_field', 'description inválida');
    return { raw, id, name, version, hestiaApi: '1.0', runtime: 'external', entry: undefined, capabilities: [...new Set(raw.capabilities)], dataSchema: 1, license: undefined, author: undefined };
  }
  if (raw.manifestVersion !== 2) err('bad_manifest_version', `manifestVersion ${String(raw.manifestVersion).slice(0, 20)} não suportada`);
  const id = plain(raw.id, 100, 'id');
  if (!ID_RE.test(id)) err('manifest_field', 'id fora do padrão reverso-DNS minúsculo');
  const name = plain(raw.name, 80, 'name');
  const version = plain(raw.version, 40, 'version');
  if (!SEMVER_RE.test(version)) err('manifest_field', 'version deve ser semver x.y.z');
  const api = parseVersion(raw.hestiaApi);
  if (!api) err('bad_api_version', 'hestiaApi inválida');
  if (api.major !== 1 || api.minor > 0) err('api_incompatible', 'hestiaApi incompatível com 1.0');
  if (!['declarative', 'script', 'external'].includes(raw.runtime)) err('manifest_field', 'runtime inválido');
  const runtime = raw.runtime;
  const description = raw.description === undefined ? undefined : plain(raw.description, 400, 'description');
  const author = raw.author === undefined ? undefined : plain(raw.author, 120, 'author');
  const license = raw.license === undefined ? undefined : plain(raw.license, 40, 'license');
  if (raw.homepage !== undefined && (typeof raw.homepage !== 'string' || raw.homepage.length > 200 || !/^https:\/\/\S+$/.test(raw.homepage))) err('manifest_field', 'homepage inválida');
  if (!Array.isArray(raw.capabilities) || raw.capabilities.length > 40) err('manifest_field', 'capabilities inválida');
  const caps = [];
  for (const c of raw.capabilities) {
    if (typeof c !== 'string' || !CAPS.has(c)) err('unknown_capability', `permissão desconhecida: ${String(c).slice(0, 60)}`);
    if (caps.includes(c)) err('manifest_field', 'capabilities repetida');
    caps.push(c);
  }
  for (const c of caps) {
    for (const need of REQUIRES[c] ?? []) if (!caps.includes(need)) err('missing_dependency', `${c} exige ${need}`);
    if (FORBIDDEN[runtime].includes(c)) err('capability_not_allowed', `${c} não é permitida no runtime ${runtime}`);
  }
  const dataSchema = raw.dataSchema === undefined ? 1 : raw.dataSchema;
  if (!Number.isInteger(dataSchema) || dataSchema < 1 || dataSchema > 9999) err('manifest_field', 'dataSchema inválido');
  let entry;
  if (runtime === 'script') {
    if (typeof raw.entry !== 'string' || raw.entry.length === 0 || raw.entry.length > 200 || raw.entry.startsWith('/') || raw.entry.includes('\\') || raw.entry.includes(':') || !/\.(m?js)$/.test(raw.entry) || raw.entry.split('/').some((s) => s === '..' || s === '.' || s === '')) {
      err('manifest_field', 'entry deve ser .js ou .mjs dentro do pacote');
    }
    entry = raw.entry;
    if (raw.external !== undefined) err('runtime_conflict', 'external só vale para runtime external');
  } else {
    if (raw.entry !== undefined) err('runtime_conflict', 'entry só vale para runtime script');
    if (raw.limits !== undefined) err('runtime_conflict', 'limits só vale para runtime script');
  }
  if (raw.limits !== undefined) {
    if (!isObj(raw.limits)) err('manifest_field', 'limits inválido');
    for (const k of ['timeoutMs', 'memoryMiB', 'maxCommandsPerAction']) {
      if (raw.limits[k] !== undefined && (!Number.isInteger(raw.limits[k]) || raw.limits[k] < 1)) err('manifest_field', `limits.${k} inválido`);
    }
  }
  if (runtime === 'external') {
    if (!isObj(raw.external) || !['renderer', 'exporter', 'analysis'].includes(raw.external.kind)) err('manifest_field', 'external inválido');
  } else if (raw.external !== undefined) err('runtime_conflict', 'external só vale para runtime external');
  if (raw.i18n !== undefined) {
    if (!isObj(raw.i18n)) err('manifest_field', 'i18n inválido');
    const langs = Object.keys(raw.i18n);
    if (langs.length > 4 || !langs.includes('pt') || !langs.includes('en')) err('manifest_field', 'i18n exige pt e en (até 4 idiomas)');
    for (const l of langs) {
      if (!/^[a-z]{2}(-[A-Z]{2})?$/.test(l) || !isObj(raw.i18n[l])) err('manifest_field', 'i18n inválido');
      const keys = Object.keys(raw.i18n[l]);
      if (keys.length > 200) err('manifest_field', 'i18n inválido');
      for (const k of keys) {
        if (!/^[A-Za-z][A-Za-z0-9_.-]{0,39}$/.test(k) || typeof raw.i18n[l][k] !== 'string' || raw.i18n[l][k].length > 200) err('manifest_field', 'i18n inválido');
      }
    }
  }
  if (raw.contributes !== undefined && !isObj(raw.contributes)) err('manifest_field', 'contributes inválido');
  return { raw, id, name, version, hestiaApi: raw.hestiaApi, runtime, entry, capabilities: caps, dataSchema, license, author, description };
}

function fileExt(p) {
  const base = p.slice(p.lastIndexOf('/') + 1);
  const dot = base.lastIndexOf('.');
  return dot < 0 ? '' : base.slice(dot + 1).toLowerCase();
}
function isBinaryMagic(data) {
  if (data.length >= 4 && data[0] === 0x7f && data[1] === 0x45 && data[2] === 0x4c && data[3] === 0x46) return true;
  if (data.length >= 2 && data[0] === 0x4d && data[1] === 0x5a) return true;
  if (data.length >= 4) {
    const m = data.readUInt32BE(0);
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(m)) return true;
  }
  return false;
}
function isWasmMagic(data) {
  return data.length >= 4 && data[0] === 0x00 && data[1] === 0x61 && data[2] === 0x73 && data[3] === 0x6d;
}
function openPackageBytes(buf) {
  const entries = readZip(buf);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let manifestBytes = null;
  const files = new Map();
  for (const e of entries) {
    const ext = fileExt(e.path);
    if (ext === 'wasm' || isWasmMagic(e.data)) err('wasm_nao_permitido', `WebAssembly de terceiros não é permitido: ${e.path}`);
    if (BIN_EXT.has(ext) || isBinaryMagic(e.data)) err('file_type', `binário não permitido: ${e.path}`);
    if (!ALLOWED_EXT.has(ext)) err('file_type', `tipo de arquivo não permitido: ${e.path}`);
    if (e.path === 'manifest.json') manifestBytes = e.data;
    else files.set(e.path, e.data);
  }
  if (!manifestBytes) err('no_manifest', 'manifest.json ausente na raiz do pacote');
  if (manifestBytes.length > LIMITS.maxManifest) err('manifest_big', 'manifest.json acima de 256 KiB');
  let text;
  try { text = decoder.decode(manifestBytes); } catch { err('manifest_json', 'manifest.json não está em UTF-8'); }
  let parsed;
  try { parsed = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text); } catch { err('manifest_json', 'manifest.json não é JSON válido'); }
  const manifest = validateManifest(parsed);
  if (manifest.entry !== undefined && !files.has(manifest.entry)) err('entry_missing', `arquivo de entrada ausente: ${manifest.entry}`);
  return { manifest, files, entries };
}

function imageKind(data) {
  if (data.length >= 8 && data[0] === 0x89 && data[1] === 0x50 && data[2] === 0x4e && data[3] === 0x47 && data[4] === 0x0d && data[5] === 0x0a && data[6] === 0x1a && data[7] === 0x0a) return { kind: 'png', ext: 'png', mime: 'image/png' };
  if (data.length >= 3 && data[0] === 0xff && data[1] === 0xd8 && data[2] === 0xff) return { kind: 'jpg', ext: 'jpg', mime: 'image/jpeg' };
  if (data.length >= 12 && data.subarray(0, 4).toString('latin1') === 'RIFF' && data.subarray(8, 12).toString('latin1') === 'WEBP') return { kind: 'webp', ext: 'webp', mime: 'image/webp' };
  return null;
}
function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}
/** Hash da ficha: amarra descrição, autor, imagem e permissões do pacote ao que foi verificado/aprovado. */
function hashFicha(meta, imgSha, permissions) {
  return sha256(Buffer.from(JSON.stringify({
    description: meta.description,
    author: meta.author,
    imageSha256: imgSha,
    permissions: [...permissions],
  }), 'utf8'));
}
/** Remove comentários JS preservando strings/templates para a varredura estática de palavras de risco. */
function semComentariosJs(code) {
  let out = '';
  let i = 0;
  const n = code.length;
  while (i < n) {
    const ch = code[i];
    if (ch === '/' && code[i + 1] === '/') {
      while (i < n && code[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && code[i + 1] === '*') {
      i += 2;
      while (i < n && !(code[i] === '*' && code[i + 1] === '/')) i += 1;
      i = Math.min(n, i + 2);
      out += ' ';
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      const start = i;
      i += 1;
      while (i < n) {
        const c = code[i];
        i += 1;
        if (c === '\\') { i += 1; continue; }
        if (c === quote) break;
      }
      out += code.slice(start, Math.min(i, n));
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}
function urlExterna(host) {
  return !FETCH_ALLOWED_HOSTS.has(String(host).toLowerCase());
}
/** Varredura estática do JS do pacote (nunca executa/importa): devolve usos de risco evidentes. */
function riscosNoCodigo(files) {
  const riscos = [];
  for (const [caminho, data] of files) {
    if (!/\.(m?js)$/i.test(caminho)) continue;
    const texto = semComentariosJs(Buffer.from(data).toString('utf8'));
    for (const { label, re } of RISK_PATTERNS) {
      if (re.test(texto)) riscos.push(`${caminho}: ${label}`);
    }
    const fetchRe = /\bfetch\s*\(\s*(?:new\s+URL\s*\(\s*)?(['"`])(https?:\/\/[^'"`\s)]+)\1/g;
    for (const m of texto.matchAll(fetchRe)) {
      let host = '';
      try { host = new URL(m[2]).hostname; } catch { host = m[2]; }
      if (urlExterna(host)) riscos.push(`${caminho}: fetch para domínio fora da lista (${host})`);
    }
    const importRe = /\bimport\s*\(\s*(?:new\s+URL\s*\(\s*)?(['"`])(https?:\/\/[^'"`\s)]+)\1/g;
    for (const m of texto.matchAll(importRe)) {
      let host = '';
      try { host = new URL(m[2]).hostname; } catch { host = m[2]; }
      if (urlExterna(host)) riscos.push(`${caminho}: import dinâmico externo (${host})`);
    }
  }
  return [...new Set(riscos)];
}
function cleanPlain(v, max, field) {
  if (typeof v !== 'string') err('meta', `campo "${field}" ausente`);
  const t = v.trim();
  if (t === '' || t.length > max) err('meta', `campo "${field}" vazio ou acima de ${max} caracteres`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f<>]/.test(t)) err('meta', `campo "${field}" contém texto não permitido`);
  return t;
}
function validateMeta(meta, manifest) {
  if (!isObj(meta)) err('meta', 'metadados do envio ausentes');
  const name = cleanPlain(meta.name, 80, 'nome');
  const id = cleanPlain(meta.id, 100, 'id');
  const version = cleanPlain(meta.version, 40, 'versão');
  const author = cleanPlain(meta.author, 120, 'autor');
  const license = cleanPlain(meta.license, 40, 'licença');
  const descriptionPt = cleanPlain(meta.descriptionPt, LIMITS.maxDesc, 'descrição PT');
  const descriptionEn = cleanPlain(meta.descriptionEn, LIMITS.maxDesc, 'descrição EN');
  if (id !== manifest.id) err('meta', 'o id do formulário não confere com o manifesto');
  if (version !== manifest.version) err('meta', 'a versão do formulário não confere com o manifesto');
  if (name !== manifest.name) err('meta', 'o nome do formulário não confere com o manifesto');
  if (!FREE_LICENSES.has(license)) err('license', `licença livre obrigatória (recebida: ${license.slice(0, 40)})`);
  if (manifest.license !== undefined && manifest.license !== license) err('license', 'a licença do manifesto não confere com a do formulário');
  return { name, id, version, author, license, description: { pt: descriptionPt, en: descriptionEn } };
}

function sensitiveUses(manifest) {
  const out = [];
  for (const c of manifest.capabilities) if (SENSITIVE[c]) out.push(`${c}: ${SENSITIVE[c]}`);
  const c = manifest.raw.contributes;
  if (isObj(c)) {
    for (const [key, label] of [['commands', 'comandos'], ['dialogs', 'diálogos'], ['panels', 'painéis'], ['tools', 'ferramentas'], ['importers', 'importadores'], ['exporters', 'exportadores'], ['checks', 'verificações'], ['actions', 'ações próprias']]) {
      if (Array.isArray(c[key]) && c[key].length > 0) out.push(`contribui ${c[key].length} ${label}`);
    }
  }
  return [...new Set(out)];
}

function readJson(file, fallback) {
  if (!existsSync(file)) return fallback;
  try { return JSON.parse(readFileSync(file, 'utf8')); } catch { err('repo_json', `JSON inválido em ${path.basename(file)}`); }
}
function readBlocked(repo) {
  const j = readJson(path.join(repo, 'bloqueados.json'), { formatVersion: 1, blocked: [] });
  const list = Array.isArray(j) ? j : j?.blocked;
  if (!Array.isArray(list)) err('repo_json', 'bloqueados.json inválido');
  const out = [];
  for (const b of list) {
    // eslint-disable-next-line no-control-regex
    if (!isObj(b) || typeof b.id !== 'string' || !ID_RE.test(b.id) || !Array.isArray(b.versions) || b.versions.length === 0 || typeof b.reason !== 'string' || b.reason.length === 0 || b.reason.length > 240 || /[\u0000-\u001f\u007f<>]/.test(b.reason)) err('repo_json', 'entrada inválida em bloqueados.json');
    for (const v of b.versions) if (typeof v !== 'string' || (v !== '*' && !SEMVER_RE.test(v))) err('repo_json', 'versão inválida em bloqueados.json');
    out.push({ id: b.id, versions: [...new Set(b.versions)], reason: b.reason.trim() });
  }
  return out;
}
function readReviewed(repo) {
  const j = readJson(path.join(repo, 'reviewed.json'), { formatVersion: 1, hashes: {} });
  if (!isObj(j) || !isObj(j.hashes)) err('repo_json', 'reviewed.json inválido');
  return j.hashes;
}
function buildCatalog(repo, entry) {
  const existing = readJson(path.join(repo, 'catalogo.json'), { formatVersion: 1, entries: [], blocked: [] });
  const entries = Array.isArray(existing?.entries) ? existing.entries.filter((e) => isObj(e) && e.id !== entry.id) : [];
  entries.push(entry);
  entries.sort((a, b) => String(a.name).localeCompare(String(b.name)) || String(a.id).localeCompare(String(b.id)));
  return { formatVersion: 1, generatedAt: new Date().toISOString(), entries, blocked: readBlocked(repo) };
}

function mdEscape(s) {
  return String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
}
function fichaMarkdown(ficha) {
  const linhas = [
    `# Ficha do suplemento ${mdEscape(ficha.name)}`, '',
    `- **ID:** \`${ficha.id}\``, `- **Versão:** ${ficha.version}`, `- **Autor:** ${mdEscape(ficha.author)}`,
    ...(ficha.githubLogin ? [`- **Login GitHub:** @${mdEscape(ficha.githubLogin)}`] : []),
    `- **Licença:** ${ficha.license}`, `- **Runtime:** ${ficha.manifest.runtime}`,
    `- **Tamanho do pacote:** ${ficha.package.size} bytes`, `- **SHA-256:** \`${ficha.package.sha256}\``,
    `- **Imagem:** ${ficha.image.mime}, ${ficha.image.size} bytes`, '',
    '## Descrição (PT)', '', mdEscape(ficha.description.pt), '',
    '## Descrição (EN)', '', mdEscape(ficha.description.en), '',
    '## Permissões pedidas', '',
    ...(ficha.permissions.length ? ficha.permissions.map((c) => `- \`${c}\``) : ['- nenhuma']), '',
    '## Usos sensíveis', '',
    ...(ficha.sensitiveUses.length ? ficha.sensitiveUses.map((c) => `- ${mdEscape(c)}`) : ['- nenhum']), '',
    '## Arquivos', '',
    ...ficha.files.map((f) => `- \`${mdEscape(f.path)}\` (${f.size} bytes)`), '',
  ];
  return `${linhas.join('\n')}\n`;
}

function parseArgs(argv) {
  const args = { zip: '', image: '', meta: '', repo: '', out: '', publicar: false, aprovar: undefined, autor: '', fichaHash: '' };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--publicar') args.publicar = true;
    else if (a === '--zip') args.zip = argv[++i] ?? '';
    else if (a === '--image') args.image = argv[++i] ?? '';
    else if (a === '--meta') args.meta = argv[++i] ?? '';
    else if (a === '--repo') args.repo = argv[++i] ?? '';
    else if (a === '--out') args.out = argv[++i] ?? '';
    else if (a === '--aprovar') args.aprovar = argv[++i] ?? '';
    else if (a === '--autor') args.autor = argv[++i] ?? '';
    else if (a === '--ficha-hash') args.fichaHash = argv[++i] ?? '';
    else err('cli', `argumento desconhecido: ${a}`);
  }
  return args;
}

const GITHUB_LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const APPROVAL_HASH_RE = /^[0-9a-fA-F]{16}$|^[0-9a-fA-F]{64}$/;
function parseApproval(text) {
  const m = /^\/aprovar ([0-9a-fA-F]{16}|[0-9a-fA-F]{64})(?: (trocar-autor))?$/.exec(String(text ?? '').trim());
  if (!m) return null;
  return { hash: m[1].toLowerCase(), trocarAutor: m[2] === 'trocar-autor' };
}
function readApproval(args) {
  if (args.aprovar !== undefined) {
    const txt = String(args.aprovar).trim();
    const parsed = parseApproval(txt) ?? (APPROVAL_HASH_RE.test(txt) ? { hash: txt.toLowerCase(), trocarAutor: false } : null);
    return parsed ? { present: true, ...parsed } : { present: true, invalid: true };
  }
  for (const key of ['APROVACAO_COMENTARIO', 'COMMENT_BODY', 'COMENTARIO', 'APROVACAO']) {
    const raw = process.env[key];
    if (typeof raw === 'string' && raw.trim() !== '') {
      const parsed = parseApproval(raw);
      return parsed ? { present: true, ...parsed } : { present: true, invalid: true };
    }
  }
  return { present: false };
}
function hashAprovadoConfere(pkgSha, hash) {
  return hash.length === 64 ? hash === pkgSha : hash === pkgSha.slice(0, 16);
}
function readFichaHashAprovada(args) {
  for (const raw of [args.fichaHash, process.env.FICHA_HASH_APROVADA, process.env.APROVACAO_FICHA_HASH]) {
    if (typeof raw === 'string' && raw.trim() !== '') return raw.trim().toLowerCase();
  }
  return '';
}
function eventAuthor(args) {
  if (typeof args.autor === 'string' && args.autor.trim() !== '') return args.autor.trim();
  for (const key of ['ISSUE_AUTHOR', 'AUTOR_GITHUB', 'GITHUB_AUTHOR', 'AUTHOR_LOGIN', 'SUBMITTER_LOGIN']) {
    const raw = process.env[key];
    if (typeof raw === 'string' && raw.trim() !== '') return raw.trim();
  }
  return '';
}
function readPublishedFicha(repo, id) {
  const file = path.join(repo, 'fichas', `${id}.json`);
  if (!existsSync(file)) return null;
  const f = readJson(file, null);
  return isObj(f) ? f : null;
}
function publishedOwner(record) {
  if (!isObj(record)) return '';
  for (const key of ['githubLogin', 'authorGithub', 'authorLogin', 'submittedBy', 'ownerLogin', 'githubAuthor']) {
    const v = record[key];
    if (typeof v === 'string' && v.trim() !== '') return v.trim();
  }
  return '';
}
function publishedVersion(repo, id, ficha) {
  if (isObj(ficha) && typeof ficha.version === 'string' && ficha.version.trim() !== '') return ficha.version.trim();
  const cat = readJson(path.join(repo, 'catalogo.json'), { formatVersion: 1, entries: [], blocked: [] });
  if (Array.isArray(cat?.entries)) {
    const entry = cat.entries.find((e) => isObj(e) && e.id === id);
    if (entry && typeof entry.version === 'string' && entry.version.trim() !== '') return entry.version.trim();
  }
  return '';
}
function parseSemver(v) {
  const m = /^([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:-([0-9A-Za-z.-]{1,20}))?$/.exec(String(v ?? ''));
  if (!m) return null;
  return { nums: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ? m[4].split('.') : [] };
}
function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i += 1) if (pa.nums[i] !== pb.nums[i]) return pa.nums[i] < pb.nums[i] ? -1 : 1;
  if (pa.pre.length === 0 && pb.pre.length === 0) return 0;
  if (pa.pre.length === 0) return 1;
  if (pb.pre.length === 0) return -1;
  const n = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < n; i += 1) {
    const x = pa.pre[i];
    const y = pb.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const nx = /^[0-9]+$/.test(x);
    const ny = /^[0-9]+$/.test(y);
    if (nx && ny) {
      const dx = Number(x);
      const dy = Number(y);
      if (dx !== dy) return dx < dy ? -1 : 1;
    } else if (nx !== ny) return nx ? -1 : 1;
    else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  let outDir = args.out;
  try {
    if (!args.zip) err('cli', 'informe --zip <arquivo>');
    if (!args.image) err('cli', 'informe --image <arquivo>');
    if (!args.meta) err('cli', 'informe --meta <arquivo>');
    if (args.publicar && !args.repo) err('cli', '--publicar exige --repo <pasta>');
    const zipBuf = readFileSync(args.zip);
    const pkg = openPackageBytes(zipBuf);
    const metaRaw = JSON.parse(readFileSync(args.meta, 'utf8'));
    const meta = validateMeta(metaRaw, pkg.manifest);
    const imageBuf = readFileSync(args.image);
    if (imageBuf.length === 0 || imageBuf.length > LIMITS.maxImage) err('image_size', 'imagem acima de 500 KB ou vazia');
    const imgKind = imageKind(imageBuf);
    if (!imgKind) err('image_format', 'imagem precisa ser PNG, JPEG ou WebP');
    const riscos = riscosNoCodigo(pkg.files);
    if (riscos.length > 0) err('codigo_risco', `código do pacote tem uso de risco evidente (sem executar nada): ${riscos.slice(0, 8).join('; ')}`);
    const pkgSha = sha256(zipBuf);
    const imgSha = sha256(imageBuf);
    const contentHash = hashFicha(meta, imgSha, pkg.manifest.capabilities);
    const repo = args.repo || process.cwd();
    const githubLogin = eventAuthor(args);
    if (githubLogin !== '' && !GITHUB_LOGIN_RE.test(githubLogin)) err('autor_evento', 'login do GitHub do evento inválido');
    const approval = readApproval(args);
    if (args.publicar) {
      if (!approval.present || approval.invalid) err('aprovacao_invalida', `publicação exige o comentário exato /aprovar ${pkgSha.slice(0, 16)} do dono do repositório`);
      if (!hashAprovadoConfere(pkgSha, approval.hash)) err('aprovacao_hash', `o pacote baixado tem SHA-256 ${pkgSha}, diferente do aprovado (${approval.hash})`);
      const fichaAprovada = readFichaHashAprovada(args);
      if (!/^[0-9a-f]{64}$/.test(fichaAprovada)) err('aprovacao_ficha_ausente', 'publicação exige o hash da ficha verificado antes da aprovação');
      if (fichaAprovada !== contentHash) err('aprovacao_ficha_mudou', 'a descrição, o autor, a imagem ou as permissões mudaram depois da verificação/aprovação');
      if (githubLogin === '') err('autor_evento', 'login do GitHub de quem enviou ausente no evento');
    }
    const fichaExistente = readPublishedFicha(repo, meta.id);
    const catalogoAtual = readJson(path.join(repo, 'catalogo.json'), { formatVersion: 1, entries: [], blocked: [] });
    const entradaExistente = Array.isArray(catalogoAtual?.entries) ? catalogoAtual.entries.find((e) => isObj(e) && e.id === meta.id) : undefined;
    const ownerExistente = publishedOwner(fichaExistente) || publishedOwner(entradaExistente);
    const versaoExistente = publishedVersion(repo, meta.id, fichaExistente);
    if (versaoExistente !== '') {
      const cmp = compareSemver(meta.version, versaoExistente);
      if ((cmp !== null && cmp <= 0) || (cmp === null && meta.version === versaoExistente)) {
        err('versao_publicada', `a versão ${meta.version} deve ser maior que a versão publicada ${versaoExistente}`);
      }
    }
    const autorDiferente = ownerExistente !== '' && githubLogin !== '' && ownerExistente.toLowerCase() !== githubLogin.toLowerCase();
    if (args.publicar && autorDiferente && !approval.trocarAutor) {
      err('autor_diferente', `o id ${meta.id} pertence ao login ${ownerExistente}; para trocar de autor use /aprovar ${pkgSha.slice(0, 16)} trocar-autor`);
    }
    const reviewed = readReviewed(repo);
    const badge = reviewed[`${meta.id}@${meta.version}`] === pkgSha ? 'reviewed' : 'community';
    const repoPath = `pacotes/${meta.id}/${meta.version}.hestiapkg`;
    const imagePath = `imagens/${meta.id}.${imgKind.ext}`;
    const ficha = {
      formatVersion: 1,
      generatedAt: new Date().toISOString(),
      id: meta.id, name: meta.name, version: meta.version, author: meta.author, githubLogin: githubLogin || null, license: meta.license,
      description: meta.description,
      contentHash,
      permissions: pkg.manifest.capabilities,
      sensitiveUses: sensitiveUses(pkg.manifest),
      badge,
      package: { fileName: repoPath, url: `${REPO_RAW}${repoPath}`, size: zipBuf.length, sha256: pkgSha },
      image: { fileName: imagePath, url: `${REPO_RAW}${imagePath}`, size: imageBuf.length, sha256: imgSha, ...imgKind },
      manifest: { runtime: pkg.manifest.runtime, hestiaApi: pkg.manifest.hestiaApi, entry: pkg.manifest.entry ?? null, dataSchema: pkg.manifest.dataSchema, license: pkg.manifest.license ?? null },
      files: pkg.entries.map((e) => ({ path: e.path, size: e.data.length })).sort((a, b) => a.path.localeCompare(b.path)),
    };
    const entry = {
      id: ficha.id, name: ficha.name, version: ficha.version, author: ficha.author, license: ficha.license,
      description: ficha.description, image: ficha.image.url,
      package: { url: ficha.package.url, sha256: ficha.package.sha256, size: ficha.package.size },
      permissions: ficha.permissions, badge,
    };
    const catalog = buildCatalog(repo, entry);
    if (args.publicar && args.repo) {
      const pkgOut = path.join(args.repo, repoPath);
      const imgOut = path.join(args.repo, imagePath);
      mkdirSync(path.dirname(pkgOut), { recursive: true });
      mkdirSync(path.dirname(imgOut), { recursive: true });
      mkdirSync(path.join(args.repo, 'fichas'), { recursive: true });
      writeFileSync(pkgOut, zipBuf);
      writeFileSync(imgOut, imageBuf);
      writeFileSync(path.join(args.repo, 'fichas', `${meta.id}.json`), `${JSON.stringify(ficha, null, 2)}\n`, 'utf8');
      writeFileSync(path.join(args.repo, 'fichas', `${meta.id}.md`), fichaMarkdown(ficha), 'utf8');
      writeFileSync(path.join(args.repo, 'catalogo.json'), `${JSON.stringify(catalog, null, 2)}\n`, 'utf8');
    }
    if (outDir) {
      mkdirSync(outDir, { recursive: true });
      writeFileSync(path.join(outDir, 'ficha.json'), `${JSON.stringify(ficha, null, 2)}\n`, 'utf8');
      writeFileSync(path.join(outDir, 'ficha.md'), fichaMarkdown(ficha), 'utf8');
      writeFileSync(path.join(outDir, 'catalogo.json'), `${JSON.stringify(catalog, null, 2)}\n`, 'utf8');
      const avisoAutor = autorDiferente
        ? `> **ATENÇÃO — autor diferente:** o ID \`${ficha.id}\` pertence ao login do GitHub \`@${mdEscape(ownerExistente)}\`; este envio veio de \`@${mdEscape(githubLogin)}\`. A publicação será recusada, salvo \`/aprovar ${pkgSha.slice(0, 16)} trocar-autor\`.`
        : '';
      const linhaAprovacao = `/aprovar ${pkgSha.slice(0, 16)}${autorDiferente ? ' trocar-autor' : ''}`;
      const md = [
        '### Verificação do suplemento', '',
        ...(avisoAutor ? [avisoAutor, ''] : []),
        `- **Resultado:** aprovado na verificação`,
        `- **Nome / ID / Versão:** ${mdEscape(ficha.name)} / \`${ficha.id}\` / ${ficha.version}`,
        `- **Login GitHub:** ${githubLogin ? `@${mdEscape(githubLogin)}` : 'não informado'}`,
        `- **Licença:** ${ficha.license}`,
        `- **Selo:** ${badge === 'reviewed' ? 'Revisado' : 'Comunidade'}`,
        `- **Tamanho:** ${ficha.package.size} bytes`,
        `- **SHA-256:** \`${ficha.package.sha256}\``,
        `- **Hash da ficha (descrição + autor + imagem + permissões):** \`${contentHash}\``,
        `- **Permissões:** ${ficha.permissions.length ? ficha.permissions.map((c) => `\`${c}\``).join(', ') : 'nenhuma'}`,
        `- **Usos sensíveis:** ${ficha.sensitiveUses.length ? ficha.sensitiveUses.map(mdEscape).join('; ') : 'nenhum'}`, '',
        `<!-- hestia-ficha-hash:${contentHash} -->`,
        'Para publicar, o dono do repositório deve comentar exatamente a linha abaixo:', '',
        linhaAprovacao,
      ].join('\n');
      writeFileSync(path.join(outDir, 'resultado.md'), `${md}\n`, 'utf8');
    }
    process.stdout.write(`${JSON.stringify({ ok: true, id: ficha.id, version: ficha.version, sha256: pkgSha, contentHash, size: zipBuf.length, badge, permissions: ficha.permissions, sensitiveUses: ficha.sensitiveUses, githubLogin: ficha.githubLogin, authorWarning: autorDiferente })}\n`);
  } catch (e) {
    const code = e instanceof VerificacaoErro ? e.code : 'unexpected';
    const message = e instanceof Error ? e.message : String(e);
    if (outDir) {
      try {
        mkdirSync(outDir, { recursive: true });
        writeFileSync(path.join(outDir, 'resultado.md'), `### Verificação recusada\n\n- **Código:** \`${code}\`\n- **Motivo:** ${mdEscape(message)}\n`, 'utf8');
      } catch { /* apenas tenta registrar o resultado */ }
    }
    process.stderr.write(`${JSON.stringify({ ok: false, code, message })}\n`);
    process.exitCode = 1;
  }
}

await main();
