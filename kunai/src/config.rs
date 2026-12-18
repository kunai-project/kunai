use huby::ByteSize;
use kunai_common::{
    bpf_events,
    config::{BpfConfig, Filter, Loader},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env::var,
    fs,
    ops::{Div, Mul},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};
use thiserror::Error;

use crate::util::{
    serde::{deserialize_opt_duration, serialize_opt_duration},
    sha256_data,
};

pub const DEFAULT_SEND_DATA_MIN_LEN: u64 = 256;
pub const DEFAULT_MAX_BUFFERED_EVENTS: u16 = 1024;

#[derive(Error, Debug)]
pub enum Error {
    #[error("invalid output {0}")]
    InvalidOutput(String),
    #[error("invalid event {0}")]
    InvalidEvent(String),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Event {
    enable: bool,
}

impl Event {
    pub fn disable(&mut self) {
        self.enable = false
    }

    pub fn enable(&mut self) {
        self.enable = true
    }

    pub fn is_enabled(&self) -> bool {
        self.enable
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Output {
    pub path: String,
    pub rotate_size: Option<ByteSize>,
    #[serde(
        serialize_with = "serialize_opt_duration",
        deserialize_with = "deserialize_opt_duration"
    )]
    pub rotate_interval: Option<Duration>,
    pub max_size: Option<ByteSize>,
    pub buffered: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Scanner {
    pub rules: Vec<PathBuf>,
    pub iocs: Vec<PathBuf>,
    pub yara: Vec<PathBuf>,
    pub min_severity: u8,
    pub show_positive_file_scan: bool,
}

/// Kunai configuration structure to be used in userland
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub host_uuid: uuid::Uuid,
    pub max_buffered_events: u16,
    pub max_eps_fs: Option<u64>,
    pub send_data_min_len: Option<u64>,
    pub harden: bool,
    pub force_load: bool,
    pub output: Output,
    pub scanner: Scanner,
    pub events: BTreeMap<bpf_events::Type, Event>,
    /// How long the user and group tables of a mount namespace are reused
    /// before /etc/passwd and /etc/group are checked again. Zero checks
    /// them on every event; unset means [DEFAULT_ACCOUNT_TABLES_REFRESH].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_duration",
        deserialize_with = "deserialize_opt_duration"
    )]
    pub account_tables_refresh: Option<Duration>,
}

/// Matches the time events already wait in the reader to be put in order,
/// so that reused tables are no older than the events they describe.
pub const DEFAULT_ACCOUNT_TABLES_REFRESH: Duration = Duration::from_millis(100);

impl Default for Config {
    fn default() -> Self {
        let mut events = BTreeMap::new();
        for v in bpf_events::Type::variants() {
            // some events get disabled by default because there are too many
            let en = !matches!(
                v,
                bpf_events::Type::Read | bpf_events::Type::Write | bpf_events::Type::WriteClose
            );

            if v.is_configurable() {
                events.insert(v, Event { enable: en });
            }
        }

        Self {
            host_uuid: Config::default_host_uuid(),
            max_buffered_events: DEFAULT_MAX_BUFFERED_EVENTS,
            // this x2 rule generally works for small values of max_buffered_events
            max_eps_fs: Some(DEFAULT_MAX_BUFFERED_EVENTS as u64 * 2),
            send_data_min_len: None,
            harden: false,
            force_load: false,
            scanner: Scanner {
                rules: vec![],
                iocs: vec![],
                yara: vec![],
                min_severity: 0,
                show_positive_file_scan: true,
            },
            output: Output {
                path: "/dev/stdout".into(),
                max_size: None,
                rotate_size: None,
                rotate_interval: None,
                buffered: false,
            },
            events,
            account_tables_refresh: None,
        }
    }
}

fn derive_uuid_from<B: AsRef<[u8]>>(bytes: B) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, bytes.as_ref())
}

fn host_uuid_from_machine_id() -> Option<uuid::Uuid> {
    if let Ok(machine_id) = fs::read_to_string("/etc/machine-id") {
        let machine_id = machine_id.trim_end();
        // we do not generate uuid if machine_id is empty string
        if machine_id.is_empty() {
            return None;
        }
        return Some(derive_uuid_from(machine_id));
    }
    None
}

fn host_uuid_from_boot_id() -> Option<uuid::Uuid> {
    if let Ok(boot_id) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        return uuid::Uuid::from_str(boot_id.trim_end()).ok();
    }
    None
}

impl Config {
    pub fn default_hardened() -> Self {
        Self {
            harden: true,
            ..Default::default()
        }
    }

    fn default_host_uuid() -> uuid::Uuid {
        var("KUNAI_HOST_UUID_SEED")
            .ok()
            .map(|seed| derive_uuid_from(&seed))
            .or_else(host_uuid_from_machine_id)
            // allow to at least have something stable accross runs
            .or_else(host_uuid_from_boot_id)
            .unwrap_or_else(uuid::Uuid::new_v4)
    }

    pub fn account_tables_refresh(&self) -> Duration {
        self.account_tables_refresh
            .unwrap_or(DEFAULT_ACCOUNT_TABLES_REFRESH)
    }

    pub fn harden(mut self, value: bool) -> Self {
        self.harden = value;
        self
    }

    pub fn output(mut self, o: Output) -> Self {
        self.output = o;
        self
    }

    pub fn stdout_output(mut self) -> Self {
        self.output = Output {
            path: "stdout".into(),
            max_size: None,
            rotate_size: None,
            rotate_interval: None,
            buffered: false,
        };
        self
    }

    pub fn enable_all(&mut self) {
        self.events.iter_mut().for_each(|(_, e)| e.enable())
    }

    pub fn disable_all(&mut self) {
        self.events.iter_mut().for_each(|(_, e)| e.disable())
    }

    /// Serialize the configuration in yaml then
    /// computes the sha256 of it
    pub fn sha256(&self) -> Result<String, serde_yaml::Error> {
        serde_yaml::to_string(self).map(sha256_data)
    }
}

impl TryFrom<Config> for Filter {
    type Error = Error;

    fn try_from(value: Config) -> Result<Self, Error> {
        (&value).try_into()
    }
}

impl TryFrom<&Config> for Filter {
    type Error = Error;

    fn try_from(value: &Config) -> Result<Self, Error> {
        let mut filter = Filter::all_disabled();

        for (ty, e) in value.events.iter() {
            // we enable event in BpfConfig only if it has been configured
            if e.enable {
                filter.enable(*ty);
            }
        }

        Ok(filter)
    }
}

impl TryFrom<Config> for BpfConfig {
    type Error = Error;

    fn try_from(value: Config) -> Result<Self, Error> {
        (&value).try_into()
    }
}

impl TryFrom<&Config> for BpfConfig {
    type Error = Error;

    fn try_from(value: &Config) -> Result<Self, Error> {
        Ok(Self {
            loader: Loader::from_own_pid(),
            filter: value.try_into()?,
            glob_max_eps_fs: value.max_eps_fs,
            task_max_eps_fs: value.max_eps_fs.map(|m| m.mul(2).div(3)),
            send_data_min_len: value.send_data_min_len.unwrap_or(DEFAULT_SEND_DATA_MIN_LEN),
        })
    }
}

#[cfg(test)]
mod test {

    use serde_yaml;
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn test_serialize() {
        let config = Config {
            ..Default::default()
        };

        println!("{}", serde_yaml::to_string(&config).unwrap());
    }

    #[test]
    fn test_serialize_btreemap() {
        let mut config = BTreeMap::<String, isize>::new();
        config.insert("c".into(), 0);
        config.insert("b".into(), 1);
        config.insert("a".into(), 2);

        println!("{}", serde_yaml::to_string(&config).unwrap());
    }

    #[test]
    fn test_machine_uuid() {
        let uuid = host_uuid_from_machine_id();
        assert!(uuid.is_some());
        println!("machine uuid: {}", uuid.unwrap())
    }

    #[test]
    fn test_boot_id_uuid() {
        let uuid = host_uuid_from_boot_id();
        assert!(uuid.is_some());
        println!("machine uuid: {}", uuid.unwrap())
    }

    #[test]
    fn test_duration_in_config() {
        let mut config = Config {
            ..Default::default()
        };

        config.output.rotate_interval = Some(Duration::from_mins(15));
        let yaml_config = serde_yaml::to_string(&config).unwrap();
        assert!(yaml_config.contains("rotate_interval: 15m"));
        config = serde_yaml::from_str(&yaml_config).unwrap();
        assert_eq!(config.output.rotate_interval, Some(Duration::from_mins(15)));
    }
}
