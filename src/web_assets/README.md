# Web assets

The strings that the firmware serves, and that a user can configure, are here as source files that you can
change. They are HTML pages, the Prometheus exposition, and CSS / JSON / JS / XML text. They are not
in `.c` files, where they are difficult to find. One generator turns them into C string literal values in the application layer.
Thus they go in flash, with no filesystem and no heap.

## Layout

| Path                                                         | What                                                                    |
| ------------------------------------------------------------ | ----------------------------------------------------------------------- |
| `input/`                                                     | One source document for each symbol, with the name of its C identifier. |
| `themes/`                                                    | CSS themes for more than one use, which a document adds with `#theme`.  |
| `wizard/build_assets.py`                                     | The generator.                                                          |
| `../network_drivers/application/web_assets/web_assets.{h,c}` | The generated output (in the repository; do not change it by hand).     |

The **base name of a file is the C symbol**: `PROTOCORE_PROV_FORM.html` becomes
`extern const char PROTOCORE_PROV_FORM[];`. The generator writes each document into the one
`application/web_assets/web_assets.{h,c}` translation unit.

All the generated assets are one machine output. Thus they are in one unit with a clear name, and not in
one file for each content type. A file for each content type would mix the source format with the output
module. It would also collide with real modules, for example the JSON codec at
`presentation/json/json.h`. The **extension selects only the lint and the transforms** (`.html`/`.svg`/`.xml`
tag checks, `.json` validation, ...), and not the output file.

## Workflow

```sh
# change a document under input/, then generate again:
python -m src.web_assets.wizard.build_assets            # (or: ... generate)

# CI / pre-commit gate - fails if the output in the repository is old:
python -m src.web_assets.wizard.build_assets check
```

The generated files are in the repository, because Arduino IDE users do not run Python. Their format
matches `clang-format`. Thus a second run of the generator gives no false change. Run the generator (and
`clang-format`) after you change a source document.

## Directives (the generator removes them, and never serves them)

HTML/XML/SVG/text use `<!--#cmd arg-->`; CSS/JS use `/*#cmd arg*/`.

| Directive     | Effect                                                                   |
| ------------- | ------------------------------------------------------------------------ |
| `#brief TEXT` | becomes the Doxygen `@brief` on the generated declaration.               |
| `#theme NAME` | puts `themes/NAME.css` (minified) before `</head>` (HTML only).          |
| `#minify`     | removes the extra white space of the markup (`<script>`/`<style>` stay). |

By default, the generator writes a document **byte for byte**, and the server sends exactly those bytes.
Each transform above is on only when the document asks for it.

## Themes

CSS palettes under `themes/`, which a page adds with `<!--#theme NAME-->`. They share the same CSS
selector set, and thus each can replace another. The repository has `crt-green`, `ssh-terminal`, `bubbly`,
`cute`, `rainbow`, `nyancat` and `keroppi`. The built-in assets have their own inline CSS, and do not use a
theme. Each theme is for the pages that you add. Put a new `.css` in `themes/` to add one.

## Templates

A document can contain `{{name}}` marks, and `send_template()` puts the values in at request time. The
value comes from a resolver in the C code, and thus there is no dependency on a `printf` format.

The Prometheus exposition (`PROTOCORE_METRICS_PROM.txt`) works in this way. It lists **each** available
metric. To turn one off, put a `#` at the start of its value line, because Prometheus ignores `#` lines.
