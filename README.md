# UNE · Tablero de la base (publicado y cifrado)

Link para compartir: **https://cdelgadobusot.github.io/une-tablero-base/**

Aquí se publica el tablero de la base de UNE, con el mapa, las cifras y «La propuesta». Solo pueden abrirlo las personas
que tienen usuario y contraseña. Se publica por excepción a D-26, autorizada por Carlos el 27/11/2026.

## Qué hay en este repositorio

- `index.html`: la pantalla para entrar. Con el usuario y la contraseña correctos, el navegador descifra el tablero.
- `datos.json`: el tablero cifrado con AES-256-GCM. Sin la clave es texto ilegible.
- `usuarios.json`: una entrada por usuario. Cada una guarda la clave del tablero envuelta con una clave que sale del
  nombre y de la contraseña juntos (PBKDF2-SHA256, 600,000 iteraciones). No lleva el nombre ni una huella de él.
- `tablero.mjs`: la herramienta para gestionar usuarios y publicar.

Lo que **nunca** se sube:
- La clave del tablero y lo de cada usuario (su nombre, su fecha y su clave derivada). Viven en
  `~/une-datos/accesos/tablero-base/`, en el equipo de Carlos, con permisos 600. Quien tenga esa carpeta puede abrir
  el tablero: no se copia a ningún lado.
- La página sin cifrar. Vive en `~/une-datos/informes/`.
- Las contraseñas. No se guardan en ningún lado.

## Órdenes

```sh
cd ~/une-tablero-base
node tablero.mjs usuario agregar ivan.quintero   # pide la contraseña dos veces, sin mostrarla, y la publica
node tablero.mjs usuario quitar ivan.quintero    # le quita el acceso y cambia la clave del tablero
node tablero.mjs usuario listar
node tablero.mjs publicar                         # cifra el tablero-base-*.html más reciente y lo publica
node tablero.mjs subir                            # si una orden anterior no pudo subir por la conexión
node tablero.mjs estado
```

- **Cambiar una contraseña:** se vuelve a correr `usuario agregar` con el mismo nombre. Eso también cambia la clave
  del tablero, para que la contraseña vieja deje de servir.
- **Cada orden publica sola.** GitHub Pages lo muestra en 1 o 2 minutos.
- **Si se corta la conexión,** la orden lo dice con claridad y no deja hacer nada más hasta correr `subir`.

## Qué protege y qué no

- **Protege contra quien encuentre el link.** Sin usuario y contraseña solo ve la pantalla de entrada. En el
  repositorio solo hay texto cifrado, y la página pide a los buscadores que no la indexen.
- **La contraseña es la defensa.** El fichero cifrado es público, así que alguien podría probar nombres y contraseñas
  sin límite en su propio equipo. Por eso:
  - se exigen 12 caracteres como mínimo (una frase de 3 o 4 palabras es mejor que una palabra corta);
  - hay que acertar el nombre y la contraseña juntos;
  - cada intento cuesta 600,000 iteraciones.
- **Quitar a alguien o cambiarle la contraseña cambia la clave del tablero.** Lo que se publique desde ese momento no
  se abre ni con su contraseña vieja ni con lo que haya guardado.
- **Lo que ya vio, ya lo vio.** Las versiones anteriores siguen en el historial de git, cifradas con la clave de
  entonces. Quien tuvo acceso a ellas puede seguir abriéndolas.
- **Lo que se ve en público:** cuántas entradas tiene `usuarios.json` y cuándo hubo cambios (todos los commits dicen
  lo mismo, «Actualiza el tablero»). No se ve quién es cada usuario.
- **Quien entra ve todo el tablero y puede copiarlo.** Solo se le da acceso a quien deba tomar decisiones con estos
  datos. La clave no se guarda en el navegador: al recargar la página, se pide otra vez.
