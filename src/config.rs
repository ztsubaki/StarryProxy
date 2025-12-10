#![allow(unused)]

use lazy_static::lazy_static;
use log::{debug, error, info, warn};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::process::exit;
use std::str::FromStr;

pub static BUFFER_SIZE: usize = 65535;
pub static TUN_IP: (u8, u8, u8, u8) = (10, 0, 0, 0);

#[derive(Deserialize, Serialize)]
struct RawConfig {
    listeners: Vec<RawListener>,
}

#[derive(Deserialize, Serialize)]
struct RawListener {
    ip_addr: String,
    port: u16,
}

pub struct Config {
    raw: RawConfig,
    pub listeners: Vec<Listener>,
}

pub struct Listener {
    pub ip_addr: IpAddr,
    pub port: u16,
}

impl RawConfig {
    fn default() -> RawConfig {
        let mut default_config = RawConfig {
            listeners: Vec::<RawListener>::new(),
        };
        default_config.listeners.push(RawListener {
            ip_addr: "127.0.0.1".to_string(),
            port: 1234,
        });
        default_config
    }
    fn new() -> Self {
        debug!("init config");
        let mut config_file =
            File::open("config.toml").unwrap_or_else(|error| match error.kind() {
                ErrorKind::NotFound => {
                    warn!("Config file not found, creating one");
                    match File::create("config.toml") {
                        Ok(mut file) => {
                            match file.write(RawConfig::default().to_string().as_bytes()) {
                                Ok(0) | Err(_) => {
                                    error!("Failed to write default config to config.toml");
                                    exit(1);
                                }
                                Ok(_) => {
                                    info!("Config file created");
                                }
                            };
                            file
                        }
                        Err(_error) => {
                            error!("Error creating config.toml");
                            exit(-1);
                        }
                    }
                }
                _ => {
                    error!("cannot open config file config.toml");
                    exit(-1);
                }
            });

        let mut buff: Vec<u8> = Vec::new();
        config_file.read_to_end(&mut buff).unwrap_or_else(|_| {
            error!("Failed to read config.toml");
            exit(-1);
        });
        let config = toml::from_slice::<RawConfig>(&buff).unwrap_or_else(|err| {
            error!("format error{}", err.message());
            exit(-1)
        });
        config
    }
    fn to_string(&self) -> String {
        toml::to_string_pretty(&self).unwrap()
    }
}

impl From<&RawListener> for Listener {
    fn from(raw: &RawListener) -> Listener {
        Listener {
            ip_addr: IpAddr::from_str(raw.ip_addr.as_str()).unwrap_or_else(|err| {
                error!("wrong ipaddr {}", err.to_string());
                exit(-1)
            }),
            port: raw.port,
        }
    }
}

impl From<RawConfig> for Config {
    fn from(raw: RawConfig) -> Config {
        Config {
            listeners: raw.listeners.iter().map(|raw| raw.into()).collect(),
            raw,
        }
    }
}

impl Config {
    fn new() -> Self {
        RawConfig::new().into()
    }

    pub fn to_string(&self) -> String {
        self.raw.to_string()
    }
}

lazy_static! {
    pub static ref CONFIG: Config = Config::new();
}
