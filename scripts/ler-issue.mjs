#!/usr/bin/env node
/* global Buffer, URL, fetch, process */
/**
 * Lê o corpo da issue do formulário do catálogo (recebido SOMENTE por variável de ambiente), confere a declaração,
 * aceita anexos apenas de endereços de anexo do próprio GitHub e grava os metadados e os arquivos baixados.
 * Nunca executa nem importa o conteúdo do pacote.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const MAX_PACOTE = 16 * 1024 * 1024;
const MAX_IMAGEM = 500 * 1024;
const HOST_ANEXO = 'github.com';
/** Armazenamento do próprio GitHub para onde os anexos de imagem redirecionam. Endereço exato: outros do mesmo provedor são recusados. */
const HOST_IMAGEM = 'github-production-user-asset-6210df.s3.amazonaws.com';
const ASSET_RE = /^\/user-attachments\/assets\/[A-Za-z0-9-]+$/;
const USER_FILE_RE = /^\/user-attachments\/files\/[0-9]+\/([^/]+)$/;
const LEGACY_FILE_RE = /^\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+\/files\/[0-9]+\/([^/]+)$/;

const norm = (s) => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/\s+/g, ' ').trim();

function isZipAttachmentName(encoded) {
  if (typeof encoded !== 'string' || encoded.length === 0 || encoded.length > 200) return false;
  if (/%2f|%5c|%00/i.test(encoded)) return false;
  let name;
  try { name = decodeURIComponent(encoded); } catch { return false; }
  if (name.length === 0 || name.length > 200) return false;
  if (!/\.zip$/i.test(name)) return false;
  for (const ch of name) {
    const code = ch.codePointAt(0);
    if (code < 0x20 || code === 0x7f || ch === '/' || ch === '\\' || ch === '"' || ch === "'" || ch === '<' || ch === '>') return false;
  }
  return true;
}

/** Endereço de anexo do próprio GitHub (https, sem credenciais, apenas os caminhos reais de anexo). */
export function isAttachmentUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 1200) return false;
  let u;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.port) return false;
  if (u.hostname !== HOST_ANEXO || u.search !== '' || u.hash !== '') return false;
  if (ASSET_RE.test(u.pathname)) return true;
  const novo = USER_FILE_RE.exec(u.pathname);
  if (novo && isZipAttachmentName(novo[1])) return true;
  const antigo = LEGACY_FILE_RE.exec(u.pathname);
  if (antigo && isZipAttachmentName(antigo[1])) return true;
  return false;
}

function htmlEscape(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function parseBody(body) {
  const sections = new Map();
  const lines = String(body ?? '').replace(/\r\n?/g, '\n').split('\n');
  let atual = null;
  let buf = [];
  const guardar = () => {
    if (atual !== null) sections.set(atual, buf.join('\n').trim());
  };
  for (const line of lines) {
    const m = /^###\s+(.+?)\s*$/.exec(line);
    if (m) {
      guardar();
      atual = norm(m[1]);
      buf = [];
    } else if (atual !== null) {
      buf.push(line);
    }
  }
  guardar();
  const pick = (...names) => {
    for (const n of names) {
      const v = sections.get(norm(n));
      if (v !== undefined) return v;
    }
    return '';
  };
  const urls = (text) => {
    const all = text.match(/https:\/\/[^\s<>()"'`]+/g) ?? [];
    const seen = new Set();
    return all.map((x) => x.replace(/[.,;]+$/, '')).filter((x) => (seen.has(x) ? false : (seen.add(x), true)));
  };
  return {
    name: pick('Nome'),
    id: pick('ID'),
    version: pick('Versão', 'Versao'),
    descriptionPt: pick('Descrição (PT)', 'Descricao (PT)'),
    descriptionEn: pick('Descrição (EN)', 'Descricao (EN)'),
    author: pick('Autor'),
    license: pick('Licença livre / Free license', 'Licença', 'Licenca'),
    declaration: pick('Declaração', 'Declaracao'),
    zipText: pick('Anexo do pacote (.zip)'),
    imageText: pick('Imagem'),
    urls,
  };
}

function validateParsed(p) {
  const campos = ['Nome', 'ID', 'Versão', 'Descrição (PT)', 'Descrição (EN)', 'Autor', 'Licença'];
  const vazios = [];
  if (!p.name || p.name === 'No response') vazios.push('Nome');
  if (!p.id || p.id === 'No response') vazios.push('ID');
  if (!p.version || p.version === 'No response') vazios.push('Versão');
  if (!p.descriptionPt || p.descriptionPt === 'No response') vazios.push('Descrição (PT)');
  if (!p.descriptionEn || p.descriptionEn === 'No response') vazios.push('Descrição (EN)');
  if (!p.author || p.author === 'No response') vazios.push('Autor');
  if (!p.license || p.license === 'No response') vazios.push('Licença');
  const boxes = [...String(p.declaration).matchAll(/^\s*-\s*\[([ xX])\]\s*(.+)$/gm)];
  if (boxes.length < 2 || boxes.some((b) => b[1] === ' ')) vazios.push('Declaração (marque as duas caixas)');
  const zipUrls = p.urls(p.zipText);
  const imageUrls = p.urls(p.imageText);
  if (zipUrls.length === 0) vazios.push('Anexo do pacote (.zip)');
  if (imageUrls.length === 0) vazios.push('Imagem');
  if (zipUrls.some((u) => !isAttachmentUrl(u))) throw new Error('O anexo do pacote precisa ser um endereço de anexo do próprio GitHub.');
  if (imageUrls.some((u) => !isAttachmentUrl(u))) throw new Error('A imagem precisa ser um endereço de anexo do próprio GitHub.');
  if (zipUrls.length !== 1 || imageUrls.length !== 1) throw new Error('Envie exatamente um pacote .zip e uma imagem nos campos indicados.');
  if (vazios.length > 0) throw new Error(`Campos obrigatórios ausentes ou incompletos: ${vazios.join(', ')}.`);
  return { zipUrl: zipUrls[0], imageUrl: imageUrls[0], labels: campos };
}

async function baixarLimitado(url, max, destino) {
  const res = await fetch(url, { redirect: 'follow', headers: { 'user-agent': 'Hestia-catalog-verifier' } });
  if (!res.ok) throw new Error(`O anexo não pôde ser baixado (HTTP ${res.status}).`);
  const finalUrl = new URL(res.url || url);
  const imagemDoGitHub = finalUrl.hostname === HOST_IMAGEM && ASSET_RE.test(new URL(url).pathname);
  if (finalUrl.protocol !== 'https:' || !(finalUrl.hostname === 'github.com' || finalUrl.hostname.endsWith('.githubusercontent.com') || imagemDoGitHub)) {
    throw new Error('O anexo redirecionou para um endereço fora do GitHub.');
  }
  const declarado = Number(res.headers.get('content-length') ?? Number.NaN);
  if (Number.isFinite(declarado) && declarado > max) throw new Error('O anexo excede o tamanho permitido.');
  const reader = res.body?.getReader?.();
  const chunks = [];
  let total = 0;
  if (reader) {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > max) {
        await reader.cancel().catch(() => undefined);
        throw new Error('O anexo excede o tamanho permitido.');
      }
      chunks.push(Buffer.from(value));
    }
  } else {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > max) throw new Error('O anexo excede o tamanho permitido.');
    chunks.push(buf);
  }
  writeFileSync(destino, Buffer.concat(chunks));
}

function arg(nome, padrao) {
  const i = process.argv.indexOf(nome);
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1] : padrao;
}

async function main() {
  const outDir = arg('--out-dir', '');
  if (!outDir) throw new Error('Uso: ler-issue.mjs --out-dir <pasta> [--baixar]');
  mkdirSync(outDir, { recursive: true });
  try {
    const parsed = parseBody(process.env.ISSUE_BODY ?? '');
    const { zipUrl, imageUrl } = validateParsed(parsed);
    const meta = {
      name: parsed.name,
      id: parsed.id,
      version: parsed.version,
      descriptionPt: parsed.descriptionPt,
      descriptionEn: parsed.descriptionEn,
      author: parsed.author,
      license: parsed.license,
    };
    writeFileSync(path.join(outDir, 'meta.json'), `${JSON.stringify(meta, null, 2)}\n`, 'utf8');
    if (process.argv.includes('--baixar')) {
      await baixarLimitado(zipUrl, MAX_PACOTE, path.join(outDir, 'pacote'));
      await baixarLimitado(imageUrl, MAX_IMAGEM, path.join(outDir, 'imagem'));
    }
    writeFileSync(path.join(outDir, 'resultado.md'), 'Envio lido e anexos baixados.\n', 'utf8');
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    writeFileSync(path.join(outDir, 'resultado.md'), `### Envio não pôde ser lido\n\n${htmlEscape(msg)}\n`, 'utf8');
    process.stderr.write(`${msg}\n`);
    process.exitCode = 1;
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);
if (isMain) await main();
