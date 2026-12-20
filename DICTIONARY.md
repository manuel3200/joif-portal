# Diccionario del Módulo — `central-portal` (Fase V3)

## 1. Arquitectura General
- **`server.js`**: Núcleo Express, CSP estricta (`script-src 'self'`), autenticación Admin (Cloudflare Access + scrypt + JWT) y Multi-Rol (`admin | master | reseller`).
- **`db.js`**: SQLite WAL con migraciones idempotentes. Incluye tablas V3: `fx_rates_cache`, `reseller_tiers`, `reseller_overrides`, `coupons`, `coupon_redemptions`, `reseller_brand_configs`, `apk_build_jobs`.
- **`fx-service.js`**: Motor `ARS ↔ USDT` con actualización automática cada 6 horas (`cloudflare-worker` → `criptoya.com` → `dolarapi.com`), override manual de emergencia y spread configurable.
- **`v3-routes.js`**: Endpoints V3 para FX, Planes `TYRO..PRAETOR`, Overrides individuales, Cupones (3 tipos), Centro de Recargas con congelamiento 30m, Impersonación solo lectura, Marca Blanca / Theme Studio (`ui_theme.json` + 3 rollbacks), Compilador APK (GitHub Actions → R2) y página pública `/app/:slug`.
- **`public/i18n.js` & `public/v3-ui.js`**: Internacionalización (`ES`/`EN`), selector `ARS`/`USDT`, zona horaria `America/Argentina/Buenos_Aires` (`UTC-3`), y vista previa de banner en `<iframe sandbox="">`.

## 2. Seguridad (JOIF Security Gate)
- **CSP estricta**: `script-src 'self'`, cero `alert()`/`confirm()`/`prompt()` nativos, cero inline JS.
- **Sanitización de Banner**: Eliminación estricta de `<script>`, `<style>`, `<iframe>`, `on*=`, `javascript:`/`data:` URIs + vista previa aislada en `<iframe sandbox="">`.
- **Keystore Marca Blanca**: Generado y cifrado con `AES-256-GCM` por revendedor. `package_name` validado por regex estricto y bloqueado tras la primera compilación.
- **Compilación**: Nunca se ejecuta Gradle en el VPS; se encola job para GitHub Actions → Cloudflare R2.

## 3. Pendientes Futuros
- Theme Studio Nivel 2 con generación asistida por IA / CSS avanzado.
- VPS propias del revendedor (BYO-VPS).
- AdMob propio para Masters en modo `VIP + Free`.
- Storage externo opcional (Supabase / S3) para APKs de revendedores.
