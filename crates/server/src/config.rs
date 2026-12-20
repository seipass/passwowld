//! Server configuration from environment variables.
//!
//! | Variable | Default | Meaning |
//! |---|---|---|
//! | `BIND_ADDR` | `0.0.0.0:8080` | listen address |
//! | `DATABASE_URL` | *(required)* | PostgreSQL connection string |
//! | `REGISTRATION_ENABLED` | `true` | allow new account registration |
//! | `JWT_SECRET` | *(ephemeral, warned)* | HS256 signing secret, >= 16 bytes |
//! | `OPAQUE_SERVER_SETUP_B64` | *(ephemeral, warned)* | base64 OPAQUE server setup |
//! | `ARGON2_MEMORY_KIB` | `65536` | Argon2id memory for new accounts |
//! | `ARGON2_ITERATIONS` | `3` | Argon2id iterations for new accounts |
//! | `ARGON2_PARALLELISM` | `4` | Argon2id parallelism for new accounts |
//! | `AUTH_RATE_LIMIT_PER_MINUTE` | `60` | per-IP and per-email auth budget (0 = off) |
//!
//! `JWT_SECRET` and `OPAQUE_SERVER_SETUP_B64` should be set in production:
//! ephemeral values invalidate access tokens (JWT) and, worse, make every
//! stored OPAQUE password file unusable after a restart (setup). The server
//! still starts without them for zero-config local evaluation, with loud
//! warnings.

use std::env;
use std::fmt;
use std::net::SocketAddr;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use passwowld_core_crypto::{Argon2Params, OpaqueServerSetup};
use rand_core::{OsRng, RngCore};
use thiserror::Error;

use crate::state::DEFAULT_AUTH_RATE_LIMIT_PER_MINUTE;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingEnv(&'static str),

    #[error("invalid socket address in BIND_ADDR: {0}")]
    InvalidBindAddr(#[from] std::net::AddrParseError),

    #[error("invalid value for {name}: {reason}")]
    InvalidEnv { name: &'static str, reason: String },
}

/// Parsed server configuration. Not `Clone`: it owns secret material.
/// `Debug` redacts secrets.
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub database_url: String,
    pub registration_enabled: bool,
    pub jwt_secret: Vec<u8>,
    pub opaque_server_setup: OpaqueServerSetup,
    pub argon2_params: Argon2Params,
    pub auth_rate_limit_per_minute: u32,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("database_url", &"[REDACTED]")
            .field("registration_enabled", &self.registration_enabled)
            .field("jwt_secret", &"[REDACTED]")
            .field("opaque_server_setup", &"[REDACTED]")
            .field("argon2_params", &self.argon2_params)
            .field(
                "auth_rate_limit_per_minute",
                &self.auth_rate_limit_per_minute,
            )
            .finish()
    }
}

fn parse_u32_env(name: &'static str, default: u32) -> Result<u32, ConfigError> {
    match env::var(name) {
        Ok(raw) => raw
            .trim()
            .parse::<u32>()
            .map_err(|_| ConfigError::InvalidEnv {
                name,
                reason: "must be an unsigned integer".to_owned(),
            }),
        Err(_) => Ok(default),
    }
}

fn jwt_secret_from_env() -> Result<Vec<u8>, ConfigError> {
    match env::var("JWT_SECRET") {
        Ok(secret) if !secret.trim().is_empty() => {
            let bytes = secret.into_bytes();
            if bytes.len() < 16 {
                return Err(ConfigError::InvalidEnv {
                    name: "JWT_SECRET",
                    reason: "must be at least 16 bytes (32+ recommended)".to_owned(),
                });
            }
            Ok(bytes)
        }
        _ => {
            tracing::warn!(
                "JWT_SECRET is not set; using an ephemeral secret. \
                 Access tokens will be invalidated on restart. \
                 Set JWT_SECRET in production."
            );
            let mut secret = vec![0u8; 32];
            OsRng.fill_bytes(&mut secret);
            Ok(secret)
        }
    }
}

fn opaque_setup_from_env() -> Result<OpaqueServerSetup, ConfigError> {
    match env::var("OPAQUE_SERVER_SETUP_B64") {
        Ok(encoded) if !encoded.trim().is_empty() => {
            let trimmed = encoded.trim();
            let bytes = STANDARD
                .decode(trimmed)
                .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
                .map_err(|_| ConfigError::InvalidEnv {
                    name: "OPAQUE_SERVER_SETUP_B64",
                    reason: "is not valid base64".to_owned(),
                })?;
            OpaqueServerSetup::deserialize(&bytes).map_err(|_| ConfigError::InvalidEnv {
                name: "OPAQUE_SERVER_SETUP_B64",
                reason: "is not a valid serialized OPAQUE server setup".to_owned(),
            })
        }
        _ => {
            tracing::warn!(
                "OPAQUE_SERVER_SETUP_B64 is not set; generating an ephemeral OPAQUE \
                 server setup. Registered accounts will NOT be able to log in after \
                 a restart. Set OPAQUE_SERVER_SETUP_B64 in production."
            );
            Ok(OpaqueServerSetup::generate())
        }
    }
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_raw = env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
        let bind_addr: SocketAddr = bind_raw.parse()?;
        let database_url =
            env::var("DATABASE_URL").map_err(|_| ConfigError::MissingEnv("DATABASE_URL"))?;
        let registration_enabled = env::var("REGISTRATION_ENABLED")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(true);

        let defaults = Argon2Params::default();
        let argon2_params = Argon2Params {
            memory_kib: parse_u32_env("ARGON2_MEMORY_KIB", defaults.memory_kib)?,
            iterations: parse_u32_env("ARGON2_ITERATIONS", defaults.iterations)?,
            parallelism: parse_u32_env("ARGON2_PARALLELISM", defaults.parallelism)?,
        };
        // Argon2 requires memory >= 8 * parallelism KiB; keep operators
        // from configuring parameters that make client derivation fail.
        if argon2_params.iterations == 0
            || argon2_params.parallelism == 0
            || argon2_params.parallelism > 64
            || argon2_params.memory_kib < 8 * argon2_params.parallelism
            || argon2_params.memory_kib > 4 * 1024 * 1024
        {
            return Err(ConfigError::InvalidEnv {
                name: "ARGON2_*",
                reason: "parameters out of supported range".to_owned(),
            });
        }

        Ok(Self {
            bind_addr,
            database_url,
            registration_enabled,
            jwt_secret: jwt_secret_from_env()?,
            opaque_server_setup: opaque_setup_from_env()?,
            argon2_params,
            auth_rate_limit_per_minute: parse_u32_env(
                "AUTH_RATE_LIMIT_PER_MINUTE",
                DEFAULT_AUTH_RATE_LIMIT_PER_MINUTE,
            )?,
        })
    }
}
