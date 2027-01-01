// Synthetic calibration fixture (NOT production code) triggering LHP-01..16
const ANALYTICS_URL = "https://www.google-analytics.com/g/collect";
const FONT_CDN = "https://fonts.googleapis.com/css2?family=Inter";
const COMPOSE_DANGER = "privileged: true\nnetwork_mode: host\n/var/run/docker.sock";
const DB_PORT_BIND = "0.0.0.0:5432:5432";
const BASE_IMAGE = "image: postgres:latest";
const LEGACY_CIPHER = "aes-256-ecb";
const static_salt = "hardcoded_demo_salt_1234";
const weakKey = pbkdf2Sync(pw, static_salt, 10000, 32, "sha256");
const UPDATE_ENDPOINT = "http://updates.untrusted-mirror.example/app.tar.gz";
const config = { telemetry_enabled: true, rejectUnauthorized: false };
const ENV_LINE = "POSTGRES_PASSWORD=demo_plain_pass_01";
const DOCKER_USER = { user: "0:0" };
function runHook(arg) { return eval(arg); }
const CORS_BAD = { origin: "*", credentials: true };
const STORAGE_CHMOD = "chmod 0777 /data/vault";
