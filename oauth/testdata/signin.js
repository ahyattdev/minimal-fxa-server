// Runs the script of the sign-in page against a fake DOM and a fake Firefox.
// Usage: node signin.js <page.html> <base URL> <passphrase> [reset]
const fs = require('fs');
const [pageFile, base, passphrase, reset] = process.argv.slice(2);

const html = fs.readFileSync(pageFile, 'utf8');
const unescape = s => s.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(n)).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const elements = {};
const element = () => ({ value: '', textContent: '', handlers: {}, addEventListener(type, f) { this.handlers[type] = f; } });
global.document = {
  getElementById: id => elements[id] ??= element(),
  body: { dataset: { config: unescape(html.match(/data-config="([^"]*)"/)[1]) } },
};
global.CustomEvent = class { constructor(type, init) { this.detail = init.detail; } };

const sent = [];
let listener;
global.window = {
  addEventListener: (type, f) => { listener = f; },
  dispatchEvent: event => {
    const { message } = JSON.parse(event.detail);
    sent.push(message);
    setTimeout(() => listener({ detail: JSON.stringify({ message: { ...message, data: { ok: true } } }) }), 5);
  },
};
const realFetch = fetch;
global.fetch = (path, options) => realFetch(base + path, options);

(0, eval)(html.split('<script>')[1].split('</script>')[0]);
const $ = id => document.getElementById(id);
if (reset) $('reset').handlers.click();
$('passphrase').value = $('confirm').value = passphrase;

$('form').handlers.submit({ preventDefault() {} }).then(() => setTimeout(() => {
  console.log(JSON.stringify({ error: $('error').textContent, status: $('status').textContent, sent }));
  process.exit(0);
}, 100));
