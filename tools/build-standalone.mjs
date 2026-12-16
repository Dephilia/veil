// Inlines src/veil.js into public/decrypt.html and public/index.html between the VEIL-CRYPTO markers.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = new URL('..', import.meta.url);
const START = '/* VEIL-CRYPTO:START */';
const END = '/* VEIL-CRYPTO:END */';

export function inlineSource() {
  const src = readFileSync(new URL('src/veil.js', root), 'utf8');
  if (/<\/script/i.test(src)) throw new Error('veil.js contains </script');
  // Classic inline script: drop `export` so declarations become plain globals.
  return src.replace(/^export\s+/gm, '').trim();
}

export function buildPages() {
  const source = inlineSource();
  return ['decrypt.html', 'index.html'].map((page) => {
    const file = fileURLToPath(new URL('public/' + page, root));
    const html = readFileSync(file, 'utf8');
    const a = html.indexOf(START);
    const b = html.indexOf(END);
    if (a < 0 || b < a) throw new Error('markers not found in ' + page);
    writeFileSync(file, html.slice(0, a + START.length) + '\n' + source + '\n' + html.slice(b));
    return file;
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) for (const f of buildPages()) console.log('built', f);
