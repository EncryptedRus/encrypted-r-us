/* ENCRYPTED R US — public tunnel launcher.
 * Wraps cloudflared's free quick tunnel, captures the public URL it prints,
 * and writes it to base-url.txt so the relay's door links + Discord embeds
 * go public automatically (no relay restart needed — it's re-read per tick).
 * Respawns the tunnel on drop and refreshes base-url.txt each time.
 *
 *   node online.js [--port 8787]
 *
 * The quick tunnel hides your origin IP: all connections are OUTBOUND from
 * this machine to Cloudflare's edge; nothing on the public DNS points at you.
 */
'use strict';
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const PORT = (() => {
  const i = process.argv.indexOf('--port');
  return i > -1 ? +process.argv[i + 1] : +process.env.PORT || 8787;
})();
const BASE_FILE = path.join(__dirname, 'base-url.txt');

const bin = [
  'C:/Program Files (x86)/cloudflared/cloudflared.exe',
  'C:/Program Files/cloudflared/cloudflared.exe',
].find(fs.existsSync) || 'cloudflared';           // last resort: PATH lookup

function start() {
  const proc = spawn(bin,
    ['tunnel', '--url', `http://127.0.0.1:${PORT}`, '--no-autoupdate'],
    { stdio: ['ignore', 'pipe', 'pipe'] });

  let gotUrl = false;
  const onData = d => {
    const s = d.toString();
    process.stderr.write(s);
    const m = s.match(/https:\/\/[\w-]+\.trycloudflare\.com/);
    if (m) {
      fs.writeFileSync(BASE_FILE, m[0]);
      if (!gotUrl) {
        gotUrl = true;
        console.log(`\n  PUBLIC BASE → ${m[0]}`);
        console.log(`  share link  → ${m[0]}/x/<current-token>/   (see current-door file or Discord)\n`);
      }
    }
  };
  proc.stdout.on('data', onData);
  proc.stderr.on('data', onData);

  proc.on('error', e => {
    console.error('could not start cloudflared:', e.message);
    console.error('install: winget install Cloudflare.cloudflared');
    process.exit(1);
  });
  proc.on('exit', c => {
    console.log(`tunnel exited (${c}) — respawning in 5s`);
    setTimeout(start, 5000);                       // keep the site live
  });
}

start();
