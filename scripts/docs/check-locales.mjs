import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, normalize, relative } from 'node:path';
import assert from 'node:assert/strict';

function pages(root, directory = root) {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    if (['commands', 'archive'].includes(entry.name)) return [];
    const path = join(directory, entry.name);
    return entry.isDirectory() ? pages(root, path) : entry.name.endsWith('.md') ? [relative(root, path)] : [];
  }).sort();
}

function collectMarkdownFiles(dir, skipNames = []) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    if (skipNames.includes(entry.name)) return [];
    const p = join(dir, entry.name);
    return entry.isDirectory() ? collectMarkdownFiles(p, skipNames) : entry.name.endsWith('.md') ? [p] : [];
  }).sort();
}

function resolveDocLink(file, relPath, isVitePressDoc) {
  if (isVitePressDoc && relPath.startsWith('/')) {
    const trimmed = relPath.replace(/^\/+/, '').replace(/\/+$/, '');
    if (!trimmed) return existsSync('docs/index.md');
    const candidates = [
      join('docs', trimmed),
      join('docs', `${trimmed}.md`),
      join('docs', trimmed, 'index.md'),
      join('docs/public', trimmed),
    ];
    return candidates.some(existsSync);
  }
  const resolved = normalize(join(dirname(file), relPath));
  if (existsSync(resolved)) return true;
  if (isVitePressDoc) {
    const trimmed = resolved.replace(/\/+$/, '');
    return existsSync(`${trimmed}.md`) || existsSync(join(trimmed, 'index.md'));
  }
  return false;
}

function checkRelativeLinks(files, { isVitePressDoc = false } = {}) {
  const linkRe = /\[[^\]]*\]\(([^)\s]+)\)/g;
  const broken = [];
  const localeMismatches = [];
  for (const file of files) {
    if (!existsSync(file)) continue;
    const raw = readFileSync(file, 'utf8').replace(/```[\s\S]*?```/g, '');
    const isEnDoc = file.startsWith('docs/en/') || file === 'docs/en/index.md';
    for (const m of raw.matchAll(linkRe)) {
      const target = m[1];
      if (/^(https?:|mailto:|#)/.test(target)) continue;
      const relPath = target.split('#', 1)[0];
      if (!relPath) continue;
      if (!resolveDocLink(file, relPath, isVitePressDoc)) {
        broken.push(`${file} -> ${target}`);
        continue;
      }
      if (isVitePressDoc && relPath.startsWith('/')) {
        const isAsset = existsSync(join('docs/public', relPath.replace(/^\/+/, '')));
        if (!isAsset) {
          if (isEnDoc && !relPath.startsWith('/en/')) {
            localeMismatches.push(`${file} (en) -> ${target} (missing /en/ prefix)`);
          } else if (!isEnDoc && relPath.startsWith('/en/')) {
            localeMismatches.push(`${file} (zh) -> ${target} (unexpected /en/ prefix)`);
          }
        }
      }
    }
  }
  assert.deepEqual(broken, [], `Broken relative markdown links:\n${broken.join('\n')}`);
  assert.deepEqual(localeMismatches, [], `Cross-locale VitePress links:\n${localeMismatches.join('\n')}`);
}

for (const section of ['guide', 'reference', 'troubleshooting']) {
  assert.deepEqual(pages(`docs/${section}`), pages(`docs/en/${section}`), `Missing translation in ${section}`);
}
assert.ok(existsSync('README.md') && existsSync('README_en.md'), 'Both README.md and README_en.md must exist');

const activeDevDocs = collectMarkdownFiles('docs/development', ['archive']);
for (const doc of activeDevDocs) {
  const body = readFileSync(doc, 'utf8');
  assert.match(body, /\p{Script=Han}/u, `Active development doc must contain Simplified Chinese: ${doc}`);
}

const repoLinkTargets = [
  'AGENTS.md',
  'README.md',
  'README_en.md',
  ...activeDevDocs,
  ...collectMarkdownFiles('skills'),
  ...collectMarkdownFiles('.agents/skills'),
];
checkRelativeLinks(repoLinkTargets);

const userSiteDocs = [
  'docs/index.md',
  'docs/en/index.md',
  ...collectMarkdownFiles('docs/guide'),
  ...collectMarkdownFiles('docs/en/guide'),
  ...collectMarkdownFiles('docs/reference', ['commands']),
  ...collectMarkdownFiles('docs/en/reference', ['commands']),
  ...collectMarkdownFiles('docs/troubleshooting'),
  ...collectMarkdownFiles('docs/en/troubleshooting'),
];
checkRelativeLinks(userSiteDocs, { isVitePressDoc: true });

console.log('Chinese and English page paths match, active dev docs are zh-CN, and all repo & user-site links are valid');
