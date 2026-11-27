#!/usr/bin/env node
// Tablero de la base de UNE, publicado cifrado en GitHub Pages (excepción a D-26 autorizada por Carlos el 27/11/2026).
//
//   node tablero.mjs usuario agregar <nombre>   crea un usuario o le cambia la contraseña (la pide dos veces, sin mostrarla)
//   node tablero.mjs usuario quitar <nombre>    le quita el acceso y cambia la clave, para que no pueda volver a abrirlo
//   node tablero.mjs usuario listar             los usuarios con acceso
//   node tablero.mjs publicar [--fuente <html>] cifra el tablero-base-*.html más reciente de ~/une-datos/informes y lo sube
//   node tablero.mjs subir                      sube lo que quedó pendiente si antes falló la conexión
//   node tablero.mjs estado                     el link, los usuarios, la última publicación y si hay algo sin subir
//
// En GitHub solo queda texto cifrado (AES-256-GCM). La clave del tablero y lo de cada usuario viven en
// ~/une-datos/accesos/tablero-base, con permisos 600, y nunca se suben. Las contraseñas no se guardan: de cada una
// queda la clave del tablero envuelta con una clave derivada del nombre y la contraseña (PBKDF2-SHA256, 600,000).
// Quitar a alguien o cambiarle la contraseña cambia la clave del tablero y la vuelve a envolver para los demás.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO = path.dirname(fileURLToPath(import.meta.url));
const LINK = 'https://cdelgadobusot.github.io/une-tablero-base/';
const RAMA = 'gh-pages';
const ACCESOS = path.join(os.homedir(), 'une-datos', 'accesos', 'tablero-base');
const INFORMES = path.join(os.homedir(), 'une-datos', 'informes');
const PATRON_FUENTE = /^tablero-base-\d{4}-\d{2}-\d{2}\.html$/;
const F_CLAVE = path.join(ACCESOS, 'clave');
const F_NOMBRES = path.join(ACCESOS, 'nombres.json');
const F_USUARIOS = path.join(REPO, 'usuarios.json');
const F_DATOS = path.join(REPO, 'datos.json');
const PUBLICABLES = ['index.html', 'usuarios.json', 'datos.json', 'robots.txt', '.nojekyll', 'README.md', 'tablero.mjs', '.gitignore'];
const ITERACIONES = 600_000;
const MIN_CONTRASENA = 12;
const MENSAJE = 'Actualiza el tablero'; // el mismo siempre: el historial público no dice cuándo entra o sale alguien

const b64 = (b) => Buffer.from(b).toString('base64');
const deB64 = (s) => Buffer.from(s, 'base64');
const fallar = (m) => { console.error(`✗ ${m}`); process.exit(1); };
const leerJSON = (f, def) => (fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : def);
const escribirPrivado = (f, texto) => { fs.writeFileSync(f, texto, { mode: 0o600 }); fs.chmodSync(f, 0o600); };
const hoy = () => new Date().toISOString().slice(0, 10);

// ── Cifrado ─────────────────────────────────────────────────────────────────────────────────────────────────
function sellar(clave, datos) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', clave, iv);
  return { iv: b64(iv), datos: b64(Buffer.concat([c.update(datos), c.final(), c.getAuthTag()])) };
}

function abrirSellado(clave, iv, datos) {
  const todo = deB64(datos);
  const d = crypto.createDecipheriv('aes-256-gcm', clave, deB64(iv));
  d.setAuthTag(todo.subarray(-16));
  return Buffer.concat([d.update(todo.subarray(0, -16)), d.final()]);
}

/** Huella pública de la clave: dice si dos ficheros usan la misma clave sin revelarla. */
const huella = (k) => crypto.createHmac('sha256', k).update('une-tablero-base/huella').digest('hex').slice(0, 16);

/** La clave propia de un usuario: depende del nombre y de la contraseña, así que hay que acertar los dos. */
const derivar = (nombre, contrasena, sal) =>
  crypto.pbkdf2Sync(`${nombre}\n${contrasena.normalize('NFKC')}`, sal, ITERACIONES, 32, 'sha256');

const envolver = (propia, sal, k) => ({ sal: b64(sal), ...renombrar(sellar(propia, k)) });
const renombrar = ({ iv, datos }) => ({ iv, clave: datos });

// ── Estado local ────────────────────────────────────────────────────────────────────────────────────────────
function prepararAccesos() {
  fs.mkdirSync(ACCESOS, { recursive: true, mode: 0o700 });
  fs.chmodSync(ACCESOS, 0o700);
}

/** La clave del tablero. Solo se crea si todavía no se publicó nada ni hay usuarios: nunca en silencio. */
function claveDatos() {
  prepararAccesos();
  const datos = leerJSON(F_DATOS, null);
  if (!fs.existsSync(F_CLAVE)) {
    const usuarios = leerJSON(F_USUARIOS, { usuarios: [] }).usuarios;
    if (datos || usuarios.length)
      fallar(`No encuentro la clave del tablero en ${F_CLAVE}, y el tablero ya está publicado con una. Corre esta orden en el equipo y la cuenta de Linux donde se creó (la de Carlos, en WSL). No creo una nueva porque dejaría a todos sin acceso.`);
    escribirPrivado(F_CLAVE, crypto.randomBytes(32).toString('base64') + '\n');
  }
  const k = deB64(fs.readFileSync(F_CLAVE, 'utf8').trim());
  if (k.length !== 32) fallar(`La clave de ${F_CLAVE} está dañada. No la toques a mano.`);
  if (datos?.huella && datos.huella !== huella(k))
    fallar(`La clave de ${F_CLAVE} no es la del tablero publicado. No cambio nada para no dejar a nadie sin acceso.`);
  return k;
}

const nombresLocales = () => leerJSON(F_NOMBRES, {});

function escribirTodo(k, nombres, datosSellados) {
  // Cada usuario se vuelve a envolver con su clave propia (guardada solo aquí) y una sal nueva no hace falta:
  // la sal es del usuario y el IV es nuevo en cada sellado. El orden se baraja para no delatar quién entró antes.
  const usuarios = Object.values(nombres)
    .map((u) => envolver(deB64(u.propia), deB64(u.sal), k))
    .sort((a, b) => a.iv.localeCompare(b.iv));
  fs.writeFileSync(F_USUARIOS, JSON.stringify({ v: 2, iteraciones: ITERACIONES, usuarios }, null, 1) + '\n');
  if (datosSellados) fs.writeFileSync(F_DATOS, JSON.stringify({ v: 2, alg: 'AES-256-GCM', huella: huella(k), ...datosSellados }) + '\n');
  escribirPrivado(F_NOMBRES, JSON.stringify(nombres, null, 2) + '\n');
}

/** Cambia la clave del tablero: vuelve a cifrar la página publicada y la envuelve otra vez para cada usuario. */
function rotar(kVieja, nombres) {
  const kNueva = crypto.randomBytes(32);
  const actual = leerJSON(F_DATOS, null);
  const sellados = actual ? sellar(kNueva, abrirSellado(kVieja, actual.iv, actual.datos)) : null;
  // Primero la clave nueva, aparte; si algo falla a medias, la vieja sigue en su sitio.
  const temporal = F_CLAVE + '.nueva';
  escribirPrivado(temporal, b64(kNueva) + '\n');
  escribirTodo(kNueva, nombres, sellados);
  fs.renameSync(temporal, F_CLAVE);
}

// ── Preguntar la contraseña sin mostrarla ──────────────────────────────────────────────────────────────────
let lineasEntrada = null; // sin terminal (pruebas), las respuestas llegan por stdin, una por línea
function preguntarOculto(texto) {
  if (!process.stdin.isTTY) {
    if (lineasEntrada === null) lineasEntrada = fs.readFileSync(0, 'utf8').split(/\r?\n/);
    return Promise.resolve(lineasEntrada.shift() ?? '');
  }
  return new Promise((listo) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    let mudo = false;
    rl._writeToOutput = (s) => { if (!mudo) rl.output.write(s); else if (/[\r\n]/.test(s)) rl.output.write('\n'); };
    rl.on('SIGINT', () => { rl.output.write('\n'); console.error('Cancelado. No cambié nada.'); process.exit(130); });
    rl.question(texto, (r) => { rl.close(); listo(r); });
    mudo = true;
  });
}

// ── Git ─────────────────────────────────────────────────────────────────────────────────────────────────────
const git = (...a) => execFileSync('git', ['-C', REPO, ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const pendientes = () => Number(git('rev-list', '--count', `origin/${RAMA}..HEAD`));

/** Antes de cambiar nada: la rama correcta, conexión con GitHub, nada a medias y el remoto sin cambios ajenos. */
function comprobarRepo() {
  if (git('rev-parse', '--abbrev-ref', 'HEAD') !== RAMA) fallar(`El repositorio ${REPO} no está en la rama ${RAMA}.`);
  try { git('fetch', '-q', 'origin', RAMA); } catch { fallar('No hay conexión con GitHub. No cambié nada: inténtalo cuando vuelva la conexión.'); }
  if (Number(git('rev-list', '--count', `HEAD..origin/${RAMA}`)) > 0)
    fallar(`GitHub tiene cambios que este equipo no tiene. No cambié nada. Trae esos cambios con «git -C ${REPO} pull» y vuelve a correr la orden.`);
  if (pendientes() > 0) fallar('Hay un cambio anterior guardado aquí que todavía no está en la web. Corre primero: node tablero.mjs subir');
}

function empujar() {
  try { git('push', '-q', 'origin', RAMA); }
  catch (e) {
    fallar(`El cambio quedó guardado en este equipo, pero NO está publicado: en la web sigue todo como antes.\n  Motivo: ${(e.stderr || e.message).trim()}\n  Cuando haya conexión, corre: node tablero.mjs subir`);
  }
  console.log(`✓ Publicado. GitHub Pages lo muestra en 1 o 2 minutos: ${LINK}`);
}

function guardarYSubir(ficheros) {
  for (const f of ficheros) if (!PUBLICABLES.includes(f)) fallar(`${f} no es publicable.`);
  git('add', '--', ...ficheros);
  const preparados = git('diff', '--cached', '--name-only').split('\n').filter(Boolean);
  const intrusos = preparados.filter((f) => !PUBLICABLES.includes(f));
  if (intrusos.length) fallar(`Hay ficheros preparados que no se publican: ${intrusos.join(', ')}. No subo nada.`);
  if (!preparados.length) return console.log('· No había cambios que subir.');
  git('commit', '-q', '-m', MENSAJE);
  empujar();
}

// ── Usuarios ────────────────────────────────────────────────────────────────────────────────────────────────
function validarNombre(n) {
  const nombre = (n ?? '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{1,39}$/.test(nombre))
    fallar('El nombre va en minúsculas, de 2 a 40 letras o cifras (se permiten . _ -), sin espacios ni tildes. Ej.: ivan.quintero');
  return nombre;
}

async function agregar(n) {
  const nombre = validarNombre(n);
  comprobarRepo();
  const k = claveDatos();
  const nombres = nombresLocales();
  const existe = nombre in nombres;
  const c1 = await preguntarOculto(`Contraseña para «${nombre}» (no se ve al escribir; ${MIN_CONTRASENA} caracteres o más): `);
  if (c1.length < MIN_CONTRASENA) fallar(`La contraseña necesita ${MIN_CONTRASENA} caracteres o más. Una frase de 3 o 4 palabras sirve. No cambié nada.`);
  if (c1.length > 200) fallar('La contraseña es demasiado larga. No cambié nada.');
  const c2 = await preguntarOculto('Repítela: ');
  if (c1 !== c2) fallar('Las dos contraseñas no coinciden. No cambié nada.');
  const sal = crypto.randomBytes(16);
  nombres[nombre] = { desde: nombres[nombre]?.desde ?? hoy(), cambio: hoy(), sal: b64(sal), propia: b64(derivar(nombre, c1, sal)) };
  if (existe) rotar(k, nombres); // la contraseña vieja sigue en el historial público: hay que cambiar la clave
  else escribirTodo(k, nombres, null);
  console.log(existe ? `✓ Contraseña cambiada: ${nombre} (y la clave del tablero, para que la vieja ya no sirva)` : `✓ Usuario creado: ${nombre}`);
  guardarYSubir(['usuarios.json', 'datos.json'].filter((f) => fs.existsSync(path.join(REPO, f))));
}

function quitar(n) {
  const nombre = validarNombre(n);
  comprobarRepo();
  const k = claveDatos();
  const nombres = nombresLocales();
  if (!(nombre in nombres)) fallar(`No hay ningún usuario «${nombre}». Mira los que hay con: node tablero.mjs usuario listar`);
  delete nombres[nombre];
  rotar(k, nombres);
  console.log(`✓ Acceso quitado: ${nombre}. Cambié la clave del tablero: ni con su contraseña ni con lo que guardó puede abrir lo que se publique desde ahora.`);
  guardarYSubir(['usuarios.json', 'datos.json'].filter((f) => fs.existsSync(path.join(REPO, f))));
}

function listar() {
  const filas = Object.entries(nombresLocales());
  if (!filas.length) return console.log('Todavía no hay usuarios. Crea uno con: node tablero.mjs usuario agregar <nombre>');
  console.log(`Usuarios con acceso (${filas.length}):`);
  for (const [n, v] of filas.sort()) console.log(`  ${n.padEnd(24)} desde ${v.desde} · contraseña del ${v.cambio}`);
  const publicados = leerJSON(F_USUARIOS, { usuarios: [] }).usuarios.length;
  if (publicados !== filas.length) console.log(`  ⚠ En la web hay ${publicados} entradas y aquí ${filas.length}. Corre «node tablero.mjs estado».`);
}

// ── Publicar la página ──────────────────────────────────────────────────────────────────────────────────────
function fuenteSegura(fuente) {
  if (!fs.existsSync(INFORMES)) fallar(`No existe la carpeta ${INFORMES}. Genera primero el tablero.`);
  let ruta = fuente;
  if (!ruta) {
    const f = fs.readdirSync(INFORMES).filter((x) => PATRON_FUENTE.test(x)).sort().pop();
    if (!f) fallar(`No hay ningún tablero-base-AAAA-MM-DD.html en ${INFORMES}.`);
    ruta = path.join(INFORMES, f);
  }
  if (!fs.existsSync(ruta)) fallar(`No existe ${ruta}.`);
  const st = fs.lstatSync(ruta);
  if (!st.isFile()) fallar('La fuente tiene que ser un fichero normal, no un enlace ni una carpeta.');
  const real = fs.realpathSync(ruta);
  if (path.dirname(real) !== fs.realpathSync(INFORMES) || !PATRON_FUENTE.test(path.basename(real)))
    fallar(`Solo se publica un tablero-base-AAAA-MM-DD.html de ${INFORMES}.`);
  return real;
}

function publicar(fuente) {
  const ruta = fuenteSegura(fuente);
  comprobarRepo();
  const html = fs.readFileSync(ruta, 'utf8');
  if (/\bPartido\b/.test(html)) fallar('La página nombra «Partido», que es un dato sensible. No la publico.');
  if (/\$\s?\d|B\/\.\s?\d/.test(html)) fallar('La página trae cifras de dinero. No la publico.');
  const k = claveDatos();
  escribirTodo(k, nombresLocales(), sellar(k, Buffer.from(html, 'utf8')));
  console.log(`✓ Cifrada: ${path.basename(ruta)} (${(html.length / 1e6).toFixed(1)} MB)`);
  guardarYSubir(['datos.json', 'usuarios.json']);
}

function subir() {
  if (git('rev-parse', '--abbrev-ref', 'HEAD') !== RAMA) fallar(`El repositorio ${REPO} no está en la rama ${RAMA}.`);
  try { git('fetch', '-q', 'origin', RAMA); } catch { fallar('Sigue sin haber conexión con GitHub.'); }
  if (pendientes() === 0) return console.log('· No hay nada pendiente: la web ya está al día.');
  empujar();
}

function estado() {
  let ultima = '—';
  try { ultima = git('log', '-1', '--format=%ci', '--', 'datos.json') || '—'; } catch { /* sin publicar */ }
  let sinSubir = 'no se pudo comprobar (sin conexión)';
  try { git('fetch', '-q', 'origin', RAMA); const p = pendientes(); sinSubir = p ? `SÍ: ${p} cambio(s). Corre «node tablero.mjs subir»` : 'nada, la web está al día'; } catch { /* sin red */ }
  console.log(`Link:        ${LINK}
Usuarios:    ${Object.keys(nombresLocales()).length}
Publicada:   ${ultima}
Sin subir:   ${sinSubir}
Clave:       ${fs.existsSync(F_CLAVE) ? F_CLAVE : 'todavía no existe'}`);
}

// ── Órdenes ─────────────────────────────────────────────────────────────────────────────────────────────────
const [orden, sub, arg] = process.argv.slice(2);
const opcion = (n) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : undefined; };
const AYUDA = fs.readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(3, 9).map((l) => l.slice(3)).join('\n');

if (orden === 'usuario' && sub === 'agregar') await agregar(arg);
else if (orden === 'usuario' && sub === 'quitar') quitar(arg);
else if (orden === 'usuario' && sub === 'listar') listar();
else if (orden === 'publicar') publicar(opcion('--fuente'));
else if (orden === 'subir') subir();
else if (orden === 'estado') estado();
else console.log(AYUDA);
