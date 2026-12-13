# 🎁 Amigo Invisible

Amigo invisible sin registros en el que ni el organizador puede saber quién regala a quién.

## Arrancar

```bash
cp .env.example .env   # y ajusta puertos / dirección pública
npm start
```

Requiere Node 20.12 o superior. No tiene dependencias.

- **Organizador:** `http://<ip-del-servidor>:3001`. Sirve para crear grupos y ver el panel, y es accesible desde la red local. No lo publiques en internet.
- **Pública:** `http://localhost:3000`. Es la que se pone online: unirse y ver el resultado.

## Cómo funciona

1. El organizador crea el grupo (participantes y exclusiones de un solo sentido) desde el puerto del organizador. El sorteo se hace en ese momento.
2. Manda el enlace del grupo, que lleva un identificador aleatorio de 43 caracteres.
3. Cada participante coge su nombre (queda bloqueado), pone una palabra secreta y ve al instante a quién le regala.

## Privacidad

- Hasta que alguien se une, su resultado está cifrado con una clave propia del grupo (`data/keys/`).
- Al unirse, se vuelve a cifrar con una clave X25519 derivada de su palabra secreta (PBKDF2) y se borra la copia que el servidor podía leer.
- Cuando se une el último, la clave del grupo se destruye.
- `data/` y `.env` no se suben al repositorio.

Online tiene que ir por HTTPS: el navegador lo necesita para cifrar.
