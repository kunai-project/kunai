use crate::bpf_events::Event;

pub type ThawProcessesEvent = Event<ThawProcessesData>;

#[repr(C)]
pub struct ThawProcessesData {}
