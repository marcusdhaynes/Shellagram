import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const revision = '293ede7b20390d04934f4beee6304c3560bbb5d6';
const upstream = 'https://github.com/TelegramOrg/Telegram-web-z.git';
const root = join(homedir(), '.shellagram-local-client', revision);
const origin = 'http://127.0.0.1:1234/';
const config = join(root, '.env');
const npm = 'npm';
const command = process.argv[2] || 'start';

function run(executable, args) {
  // All command arguments are fixed by this launcher; no credentials are passed on the command line.
  const windowsNpm = process.platform === 'win32' && executable === npm;
  const result = windowsNpm
    ? spawnSync('cmd.exe', ['/d','/c','npm '+args.join(' ')], { cwd:root, stdio:'inherit', shell:false })
    : spawnSync(executable, args, { cwd:root, stdio:'inherit', shell:false });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(executable + ' failed (' + result.status + ')');
}

function prepare() {
  const [major,minor] = process.versions.node.split('.').map(Number);
  if (!((major===24 && minor>=15) || major===26)) throw new Error('This upstream version requires Node 24.15+ or 26.');
  mkdirSync(root,{recursive:true});
  if (!existsSync(join(root,'.git'))) run('git',['init','--quiet']);
  if (!existsSync(join(root,'package-lock.json'))) {
    run('git',['fetch','--depth=1',upstream,revision]);
    run('git',['checkout','--detach',revision]);
  }
  const head=spawnSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8'});
  if (head.status!==0 || head.stdout.trim()!==revision) throw new Error('Unexpected upstream checkout.');
  const dirty=spawnSync('git',['status','--porcelain','--untracked-files=normal'],{cwd:root,encoding:'utf8'});
  if (dirty.status!==0 || dirty.stdout.trim()) throw new Error('Upstream source has local changes; refusing to launch.');
  if (!existsSync(config)) {
    writeFileSync(config,'TELEGRAM_API_ID=\nTELEGRAM_API_HASH=\nBASE_URL='+origin+'\nAPP_TITLE=Shellagram (unofficial Telegram client)\nAPP_NAME=Shellagram\n',{flag:'wx',mode:0o600});
  }
  if (!existsSync(join(root,'node_modules','vite','package.json'))) run(npm,['ci']);
  console.log('Local client prepared. Private configuration: '+config);
}
function start() {
  prepare();
  const values=readFileSync(config,'utf8');
  if (!/^TELEGRAM_API_ID=\d+\s*$/m.test(values) || !/^TELEGRAM_API_HASH=[a-fA-F0-9]{32}\s*$/m.test(values)) throw new Error('Set your registered application credentials in the private configuration file before starting.');
  console.log('Open '+origin+' after the local server starts. Authentication stays with the upstream Telegram client.');
  run(npm,['run','dev','--','--host','127.0.0.1','--port','1234','--strictPort']);
}
try {
  if (command==='prepare') prepare();
  else if (command==='start') start();
  else throw new Error('Use prepare or start.');
} catch (error) { console.error(error.message); process.exitCode=1; }
