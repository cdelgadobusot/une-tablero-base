#!/usr/bin/env node
// Tablero de la base de UNE, publicado cifrado en GitHub Pages (excepción a D-26 autorizada por Carlos el 27/11/2026).
//
//   node tablero.mjs usuario agregar <nombre>   crea o cambia un usuario: pide la contraseña dos veces, sin mostrarla
//   node tablero.mjs usuario quitar <nombre>    le quita el acceso
//   node tablero.mjs usuario listar             los usuarios con acceso
//   node tablero.mjs publicar [--fuente <html>] cifra la página más reciente de ~/une-datos/informes y la sube
//   node tablero.mjs estado                     el link, los usuarios y la última publicación
//
// Lo que queda en GitHub es solo texto cifrado (AES-256-GCM). La clave de datos y la lista de nombres viven en
// ~/une-datos/accesos/tablero-base, con permisos 600, y nunca se suben. Las contraseñas no se guardan en ningún lado:
// de cada una solo queda la clave de datos envuelta con ella (PBKDF2-SHA256, 600,000 iteraciones).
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
const F_CLAVE = path.join(ACCESOS, 'clave');
const F_NOMBRES = path.join(ACCESOS, 'nombres.json');
const F_USUARIOS = path.join(REPO, 'usuarios.json');
const F_DATOS = path.join(REPO, 'datos.json');
const PUBLICABLES = ['index.html', 'usuarios.json', 'datos.json', 'robots.txt', '.nojekyll', 'README.md', 'tablero.mjs', '.gitignore'];
const ITERACIONES = 600_000;
const MIN_CONTRASENA = 12;

const b64 = (b) => Buffer.from(b).toString('base64');
const fallar = (m) => { console.error(`✗ ${m}`); process.exit(1); };
const leerJSON = (f, def) => (fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : def);
const escribirPrivado = (f, texto) => { fs.writeFileSync(f, texto, { mode: 0o600 }); fs.chmodSync(f, 0o600); };

// ── Claves ──────────────────────────────────────────────────────────────────────────────────────────────────
function claveDatos() {
  fs.mkdirSync(ACCESOS, { recursive: true, mode: 0o700 });
  fs.chmodSync(ACCESOS, 0o700);
  if (!fs.existsSync(F_CLAVE)) escribirPrivado(F_CLAVE, crypto.randomBytes(32).toString('base64') + '\n');
  const k = Buffer.from(fs.readFileSync(F_CLAVE, 'utf8').trim(), 'base64');
  if (k.length !== 32) fallar(`La clave de ${F_CLAVE} no es de 32 bytes. No la toques a mano.`);
  return k;
}

export const idUsuario = (nombre) =>
  crypto.createHash('sha256').update(nombre.trim().toLowerCase()).digest('hex').slice(0, 16);

function sellar(clave, datos) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', clave, iv);
  return { iv: b64(iv), datos: b64(Buffer.concat([c.update(datos), c.final(), c.getAuthTag()])) };
}

function entrada(nombre, contrasena, k) {
  const sal = crypto.randomBytes(16);
  const propia = crypto.pbkdf2Sync(contrasena.normalize('NFKC'), sal, ITERACIONES, 32, 'sha256');
  const s = sellar(propia, k);
  return { id: idUsuario(nombre), sal: b64(sal), iv: s.iv, clave: s.datos };
}

// ── Preguntar la contraseña sin mostrarla ──────────────────────────────────────────────────────────────────
let lineasEntrada = null; // si la entrada no es una terminal (pruebas), las respuestas llegan por stdin, una por línea
function preguntarOculto(texto) {
  if (!process.stdin.isTTY) {
    if (lineasEntrada === null) lineasEntrada = fs.readFileSync(0, 'utf8').split(/\r?\n/);
    return Promise.resolve(lineasEntrada.shift() ?? '');
  }
  return new Promise((listo) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    let mudo = false;
    rl._writeToOutput = (s) => { if (!mudo) rl.output.write(s); else if (/[\r\n]/.test(s)) rl.output.write('\n'); };
    rl.question(texto, (r) => { rl.close(); listo(r); });
    mudo = true;
  });
}

// ── Git ─────────────────────────────────────────────────────────────────────────────────────────────────────
const git = (...a) => execFileSync('git', ['-C', REPO, ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

function subir(mensaje, ficheros) {
  if (git('rev-parse', '--abbrev-ref', 'HEAD') !== RAMA) fallar(`El repositorio ${REPO} no está en la rama ${RAMA}.`);
  for (const f of ficheros) if (!PUBLICABLES.includes(f)) fallar(`${f} no es publicable.`);
  git('add', '--', ...ficheros);
  const intrusos = git('diff', '--cached', '--name-only').split('\n').filter((f) => f && !PUBLICABLES.includes(f));
  if (intrusos.length) fallar(`Hay ficheros preparados que no se publican: ${intrusos.join(', ')}. No subo nada.`);
  if (!git('diff', '--cached', '--name-only')) return console.log('· No había cambios que subir.');
  git('commit', '-q', '-m', mensaje);
  try { git('push', '-q', 'origin', RAMA); } catch (e) { fallar(`No se pudo subir: ${e.stderr || e.message}`); }
  console.log(`✓ Subido. GitHub Pages lo muestra en 1 o 2 minutos: ${LINK}`);
}

// ── Usuarios ────────────────────────────────────────────────────────────────────────────────────────────────
function validarNombre(n) {
  const nombre = (n ?? '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{1,39}$/.test(nombre)) fallar('El nombre va en minúsculas, de 2 a 40 letras o cifras (se permiten . _ -), sin espacios ni tildes. Ej.: ivan.quintero');
  return nombre;
}

async function agregar(n) {
  const nombre = validarNombre(n);
  const k = claveDatos();
  const usuarios = leerJSON(F_USUARIOS, { v: 1, iteraciones: ITERACIONES, usuarios: [] });
  const nombres = leerJSON(F_NOMBRES, {});
  const existe = nombre in nombres;
  const c1 = await preguntarOculto(`Contraseña para «${nombre}» (no se ve al escribir, ${MIN_CONTRASENA} caracteres o más): `);
  if (c1.length < MIN_CONTRASENA) fallar(`La contraseña necesita ${MIN_CONTRASENA} caracteres o más. Una frase de 3 o 4 palabras sirve.`);
  if (c1.length > 200) fallar('La contraseña es demasiado larga.');
  const c2 = await preguntarOculto('Repítela: ');
  if (c1 !== c2) fallar('Las dos contraseñas no coinciden. No cambié nada.');
  const e = entrada(nombre, c1, k);
  usuarios.usuarios = usuarios.usuarios.filter((u) => u.id !== e.id).concat(e);
  usuarios.iteraciones = ITERACIONES;
  nombres[nombre] = { id: e.id, desde: nombres[nombre]?.desde ?? new Date().toISOString().slice(0, 10), cambio: new Date().toISOString().slice(0, 10) };
  fs.writeFileSync(F_USUARIOS, JSON.stringify(usuarios, null, 1) + '\n');
  escribirPrivado(F_NOMBRES, JSON.stringify(nombres, null, 2) + '\n');
  console.log(`✓ ${existe ? 'Contraseña cambiada' : 'Usuario creado'}: ${nombre}`);
  subir(existe ? 'Cambia una contraseña' : 'Agrega un usuario', ['usuarios.json']);
}

function quitar(n) {
  const nombre = validarNombre(n);
  const nombres = leerJSON(F_NOMBRES, {});
  const id = nombres[nombre]?.id ?? idUsuario(nombre);
  const usuarios = leerJSON(F_USUARIOS, { v: 1, iteraciones: ITERACIONES, usuarios: [] });
  const antes = usuarios.usuarios.length;
  usuarios.usuarios = usuarios.usuarios.filter((u) => u.id !== id);
  if (usuarios.usuarios.length === antes) fallar(`No hay ningún usuario «${nombre}».`);
  delete nombres[nombre];
  fs.writeFileSync(F_USUARIOS, JSON.stringify(usuarios, null, 1) + '\n');
  escribirPrivado(F_NOMBRES, JSON.stringify(nombres, null, 2) + '\n');
  console.log(`✓ Acceso quitado: ${nombre}`);
  subir('Quita un usuario', ['usuarios.json']);
}

function listar() {
  const nombres = leerJSON(F_NOMBRES, {});
  const ids = new Set(leerJSON(F_USUARIOS, { usuarios: [] }).usuarios.map((u) => u.id));
  const filas = Object.entries(nombres).filter(([, v]) => ids.has(v.id));
  if (!filas.length) return console.log('Todavía no hay usuarios. Crea uno con: node tablero.mjs usuario agregar <nombre>');
  console.log(`Usuarios con acceso (${filas.length}):`);
  for (const [n, v] of filas.sort()) console.log(`  ${n.padEnd(24)} desde ${v.desde} · contraseña del ${v.cambio}`);
  const huerfanos = ids.size - filas.length;
  if (huerfanos > 0) console.log(`  + ${huerfanos} sin nombre en este equipo (se crearon en otro lado).`);
}

// ── Publicar la página ──────────────────────────────────────────────────────────────────────────────────────
function masReciente() {
  const f = fs.readdirSync(INFORMES).filter((x) => /^tablero-base-\d{4}-\d{2}-\d{2}\.html$/.test(x)).sort().pop();
  if (!f) fallar(`No hay ningún tablero-base-AAAA-MM-DD.html en ${INFORMES}.`);
  return path.join(INFORMES, f);
}

function publicar(fuente) {
  const ruta = path.resolve(fuente ?? masReciente());
  if (!ruta.startsWith(INFORMES + path.sep)) fallar(`Solo se publica desde ${INFORMES}.`);
  const html = fs.readFileSync(ruta, 'utf8');
  if (/\bPartido\b/.test(html)) fallar('La página nombra «Partido», que es un dato sensible. No la publico.');
  if (/\$\s?\d|B\/\.\s?\d/.test(html)) fallar('La página trae cifras de dinero. No la publico.');
  const s = sellar(claveDatos(), Buffer.from(html, 'utf8'));
  fs.writeFileSync(F_DATOS, JSON.stringify({ v: 1, alg: 'AES-256-GCM', ...s }) + '\n');
  console.log(`✓ Cifrada: ${path.basename(ruta)} (${(html.length / 1e6).toFixed(1)} MB)`);
  subir(`Publica ${path.basename(ruta, '.html')}`, ['datos.json']);
}

function estado() {
  const u = leerJSON(F_USUARIOS, { usuarios: [] }).usuarios.length;
  let ultima = '—';
  try { ultima = git('log', '-1', '--format=%ci · %s', '--', 'datos.json'); } catch { /* sin publicar */ }
  console.log(`Link:      ${LINK}\nUsuarios:  ${u}\nPublicada: ${ultima}\nClave:     ${fs.existsSync(F_CLAVE) ? F_CLAVE : 'todavía no existe'}`);
}

// ── Órdenes ─────────────────────────────────────────────────────────────────────────────────────────────────
const [orden, sub, arg] = process.argv.slice(2);
const opcion = (n) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : undefined; };
const AYUDA = fs.readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(3, 8).map((l) => l.slice(3)).join('\n');

if (orden === 'usuario' && sub === 'agregar') await agregar(arg);
else if (orden === 'usuario' && sub === 'quitar') quitar(arg);
else if (orden === 'usuario' && sub === 'listar') listar();
else if (orden === 'publicar') publicar(opcion('--fuente'));
else if (orden === 'estado') estado();
else console.log(AYUDA);
