import hashlib, json, pathlib, re, subprocess, sys

target, output = sys.argv[1:]
cargo = lambda *args: subprocess.check_output(['cargo', *args], text=True)
tree = cargo('tree','--locked','--edges','normal,build','--target',target,'--prefix','none','--format','{p}')
metadata = json.loads(cargo('metadata','--locked','--format-version','1','--filter-platform',target))
compiled = {line.rsplit(' (*)',1)[0].split(' (',1)[0] for line in tree.splitlines()}
packages = sorted((p for p in metadata['packages'] if p['source'] and f"{p['name']} v{p['version']}" in compiled), key=lambda p: (p['name'], p['version']))
lock = hashlib.sha256(pathlib.Path('Cargo.lock').read_bytes()).hexdigest()
f = pathlib.Path(output)
contents = [
    'OwnRelay 0.1.0 — Third-party notices',
    f'Release target: {target}; default Cargo features.',
    'Scope: resolved runtime, build, and proc-macro dependencies. Upstream notices are included as supplied.',
    f'Cargo.lock SHA-256: {lock}', '',
    'Package inventory:',
]
for p in packages:
    contents.append(f"- {p['name']} {p['version']}: {p['license'] or 'see license file'}")
missing = []
for p in packages:
    root = pathlib.Path(p['manifest_path']).parent
    candidates = {
        x for x in root.rglob('*')
        if x.is_file() and re.match(r'^(licen[cs]e|copying|notice|third[-_]party[-_]notices)([._ -]|$)',x.name,re.I)
    }
    if p['license_file']:
        candidates.add(root / p['license_file'])
    if not candidates:
        missing.append(f"{p['name']} {p['version']}")
    contents += ['', '=' * 76, f"{p['name']} {p['version']} ({p['license'] or 'see original notice'})", f"Crate: https://crates.io/crates/{p['name']}/{p['version']}"]
    if p['authors']:
        contents += ['Cargo authors: '+ '; '.join(p['authors'])]
    if p['repository']:
        contents += ['Repository: ' + p['repository']]
    for candidate in sorted(candidates):
        contents += ['', '--- ' + str(candidate.relative_to(root)) + ' ---', candidate.read_text(encoding='utf-8').rstrip()]
if missing:
    raise SystemExit(f'Packages without notice files: {missing}')
f.write_text('\n'.join(contents)+'\n',encoding='utf-8')
print(f'{len(packages)} dependencies; {f.stat().st_size} notice bytes')
