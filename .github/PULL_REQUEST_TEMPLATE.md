## Resumen de los cambios

Describe brevemente qué implementa o corrige este Pull Request y por qué es necesario.

## Tipo de cambio

- [ ] Corrección de error (*bugfix*)
- [ ] Nueva funcionalidad (*feature*)
- [ ] Mejora de interfaz o textos en español
- [ ] Empaquetado, CI/CD o documentación
- [ ] Refactorización o pruebas unitarias

## Módulo(s) afectado(s)

- [ ] Frontend (`src/`)
- [ ] Backend Rust (`src-tauri/src/`)
- [ ] Scripts de empaquetado / Workflows (`.github/`, `scripts/`)
- [ ] Documentación (`README.md`, `SECURITY.md`, etc.)

## Lista de verificación obligatoria

- [ ] `npm run build` compila sin errores en TypeScript/Vite.
- [ ] `cargo check --all-targets` finaliza sin errores en `src-tauri/`.
- [ ] `cargo test` supera todas las pruebas unitarias en `src-tauri/`.
- [ ] Los textos visibles mantienen un español claro, cercano y coherente con el branding de **DTV Urquiza S.L.** (`src/config/branding.ts` / `src-tauri/src/branding.rs`).
- [ ] Si se modifican rutas de limpieza o cuarentena `.dtvq`, se mantienen las garantías de seguridad y pruebas correspondientes.

## Capturas o salidas de consola (opcional)

Adjunta capturas de pantalla o resultados de prueba si el cambio afecta a la interfaz o a la detección de hardware.
