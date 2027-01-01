// Synthetic calibration fixture (hardened self-hosted baseline: 0 findings)
const LOCAL_SYNC_URL = "https://127.0.0.1:8443/sync";
const LOCAL_FONT = "/assets/inter-local.woff2";
const COMPOSE_SAFE = "read_only: true\ncap_drop: [ALL]\nsecurity_opt: [no-new-privileges:true]";
const DB_PORT_BIND = "127.0.0.1:5432:5432";
const BASE_IMAGE = "image: postgres@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const MODERN_CIPHER = "xchacha20-poly1305";
const derived = pbkdf2Sync(pw, randomSaltBytes, 600000, 32, "sha256");
const LOCAL_DEV_HEALTH = "http://127.0.0.1:8080/health";
const config = { telemetry_enabled: false, rejectUnauthorized: true };
const ENV_LINE = "POSTGRES_PASSWORD=${VAULT_POSTGRES_PASSWORD}";
const RUN_UID = 10001;
const CORS_SAFE = { origin: "https://notes.home.arpa", credentials: true };
const STORAGE_MODE = "0600";
