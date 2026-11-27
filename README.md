# UNE · Tablero de la base (publicado y cifrado)

Link para compartir: **https://cdelgadobusot.github.io/une-tablero-base/**

Aquí se publica el tablero de la base de UNE, con el mapa, las cifras y «La propuesta». Solo pueden abrirlo las personas
que tienen usuario y contraseña. Se publica por excepción a D-26, autorizada por Carlos el 27/11/2026.

## Qué hay en este repositorio

- `index.html`: la pantalla para entrar. Con el usuario y la contraseña correctos, el navegador descifra el tablero.
- `datos.json`: el tablero cifrado con AES-256-GCM. Sin la clave es texto ilegible.
- `usuarios.json`: una entrada por usuario. Cada una guarda la clave del tablero envuelta con la contraseña de ese
  usuario (PBKDF2-SHA256, 600,000 iteraciones), y el nombre va como huella, no en claro.
- `tablero.mjs`: la herramienta para gestionar usuarios y publicar.

Lo que **nunca** se sube:
- La clave del tablero y la lista de nombres. Viven en `~/une-datos/accesos/tablero-base/`, en el equipo de Carlos,
  con permisos 600.
- La página sin cifrar. Vive en `~/une-datos/informes/`.
- Las contraseñas. No se guardan en ningún lado.

## Órdenes

```sh
cd ~/une-tablero-base
node tablero.mjs usuario agregar ivan.quintero   # pide la contraseña dos veces, sin mostrarla, y la sube
node tablero.mjs usuario quitar ivan.quintero
node tablero.mjs usuario listar
node tablero.mjs publicar                         # cifra el tablero-base-*.html más reciente y lo sube
node tablero.mjs estado
```

Para cambiar la contraseña de alguien, se vuelve a correr `usuario agregar` con su nombre.

Cada orden sube el cambio sola. GitHub Pages lo muestra en 1 o 2 minutos.

## Qué protege y qué no

- **Protege** contra quien encuentre el link: sin usuario y contraseña solo ve la pantalla de entrada, y en el
  repositorio solo hay texto cifrado. La página pide a los buscadores que no la indexen.
- **La contraseña es la defensa.** El fichero cifrado es público, así que alguien podría probar contraseñas sin
  límite. Por eso se exigen 12 caracteres como mínimo. Una frase de 3 o 4 palabras es mejor que una palabra corta.
- **Quitar a alguien** le impide entrar con su contraseña. Pero quien ya entró pudo guardar la clave del tablero, y el
  historial de git conserva las versiones anteriores. Si hay que cortar del todo a alguien que ya tuvo acceso, hay
  que cambiar la clave: se borra `~/une-datos/accesos/tablero-base/clave`, se publica de nuevo y se vuelve a crear a
  cada usuario.
- Quien entra ve todo el tablero y puede copiarlo. Solo se le da acceso a quien deba tomar decisiones con estos datos.
