# GroundGuard

Detecta y limpia la infección de **Ground.exe** (familia *Grenam* / *Trojan.Renamer*) en el disco y en los pendrives o discos USB que se conectan.

No es un antivirus completo: solo cubre esta familia. Úsalo junto a Defender o Malwarebytes.

## Descarga

Baja `GroundGuard-Setup.exe` de la [última versión](../../releases/latest) y ejecútalo como administrador. Si prefieres no instalar nada, en la misma página está `GroundGuard.exe` suelto.

Windows SmartScreen puede avisar de que el editor es desconocido, porque el exe no está firmado: *Más información → Ejecutar de todas formas*.

## Cómo infecta Ground.exe

1. Renombra cada `.exe` a `g<nombre>.exe` y lo marca como oculto y de sistema.
2. En el lugar del original deja una copia de sí mismo (unos 534 KB) con el mismo nombre.
3. Se copia a `%APPDATA%\Ground.exe` y escribe `HKLM\SOFTWARE\Ground = 1`.
4. Se copia a las unidades USB.

## Qué detecta

- Pares `X.exe` + `gX.exe` oculto en los que `X.exe` pesa entre 500 y 600 KB, o tiene el mismo hash que tu `Ground.exe`.
- El dropper `Ground.exe`.
- Reinfecciones en cadena (`X.exe`, `gX.exe`, `ggX.exe`); el original es el último de la cadena.
- Pares en los que alguien ya quitó el atributo oculto a `gX.exe`. Solo los marca si el hash coincide con otro archivo infectado o con tu `Ground.exe`.
- Originales huérfanos: un `gX.exe` oculto y de sistema, con cabecera PE válida, sin la copia falsa al lado. Pasa cuando otro antivirus borró el virus pero no devolvió el original. Aparecen con confianza *baja* y sin marcar; la limpieza automática no los toca. No se buscan dentro de la carpeta de Windows.

## Qué hace al limpiar

- Mueve la copia falsa a la cuarentena (`%PROGRAMDATA%\GroundGuard\Quarantine`) y renombra `gX.exe` a `X.exe`. Si un paso falla, deshace los anteriores.
- Un huérfano se recupera como `X.exe` solo si no existe ya un archivo con ese nombre.
- *Limpiar sistema* cierra `Ground.exe`, lo pone en cuarentena, borra la marca del registro y quita lo que lo arranca con Windows:
  - valores de `Run`, `RunOnce` y `Policies\Explorer\Run` cuyo ejecutable se llame `Ground.exe`, en HKCU y en HKLM (vistas de 64 y 32 bits);
  - en las carpetas Inicio (la tuya, la de cada perfil y la común): copias de `Ground.exe`, exe con el mismo hash y accesos directos que apuntan a `Ground.exe`. Van a la cuarentena.

  GroundGuard revisa estas entradas al abrirse y después de cada análisis; si encuentra alguna, la tarjeta de estado se pone en rojo y el log dice dónde está.
- Después de limpiar, vuelve a escanear esas carpetas, hasta dos veces.
- Si Windows niega el acceso, cierra los procesos que usan el archivo, le quita los atributos, toma posesión (`takeown`), restablece la ACL y da control total a Administradores (`icacls`). Si aun así sigue bloqueado, deja la operación programada para el próximo reinicio. Para esto hay que ejecutarlo como administrador.
- Desde la pestaña *Cuarentena* se puede restaurar, eliminar o vaciar todo.

Al detectar una unidad nueva la escanea sola; si está marcada *Limpiar automáticamente al detectar*, también la limpia. El log indica cuántas carpetas no se pudieron leer. Al cerrar la ventana sigue en la bandeja del sistema.

## Uso

```bat
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python main.py
```

Ejecútalo como administrador para poder limpiar `HKLM` y las carpetas de otros usuarios.

Por consola:

```bat
python -m groundguard.cli C:\ E:\          :: solo informa
python -m groundguard.cli E:\ --clean      :: limpia
```

## Instalación

El instalador ofrece crear un icono en el escritorio e iniciar GroundGuard con Windows (opción marcada por defecto). Con el inicio activado, cada arranque revisa los USB ya conectados y luego los que se conecten. Solo corre una instancia a la vez.

Al terminar, el instalador abre GroundGuard con `--scan`, que escanea todos los discos y los USB conectados.

## Compilar

`build.bat` genera `dist\GroundGuard.exe`. Si tienes [Inno Setup 6](https://jrsoftware.org/isdl.php), también genera `installer\GroundGuard-Setup.exe`.

Para publicar una versión, sube la versión en `groundguard/__init__.py` y en `installer.iss`, y luego sube un tag:

```bat
git tag v0.4.0
git push origin v0.4.0
```

El workflow `build-windows` pasa los tests, compila y crea el Release con `GroundGuard-Setup.exe` y `GroundGuard.exe`. También se puede lanzar a mano desde *Actions → build-windows → Run workflow*; así no crea Release y deja los archivos en el artefacto `GroundGuard-Setup`.

`installer.iss` debe guardarse en UTF-8 con BOM; sin BOM, Inno Setup rompe las tildes.

El icono `assets\groundguard.ico` sale del mismo dibujo que usa la interfaz. Si cambias el escudo en `groundguard/theme.py`, regenéralo con `.venv\Scripts\python tools\make_icon.py`.

## Tests

```bat
.venv\Scripts\pip install pytest
.venv\Scripts\python -m pytest
```

## Limitaciones

- Si un exe infectado está en uso, puede hacer falta reiniciar en modo seguro y repetir.
- No detecta variantes que no usen el prefijo `g` o que pesen fuera del rango de 500 a 600 KB.
- Todavía no restaura los archivos `g<nombre>.ico` (variante *Grenam.B*).
- De las claves `Run` de usuario solo revisa la del usuario que abre GroundGuard, no las de otros perfiles.
