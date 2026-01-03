use lazy_static::lazy_static;
use tokio::sync::RwLock;

lazy_static! {
    pub static ref TCP_NAT_TABLE: RwLock<TcpNatTable> = RwLock::new(TcpNatTable::new());
    pub static ref UDP_NAT_TABLE: RwLock<IcmpNatTable> = RwLock::new(IcmpNatTable::new());
    pub static ref ICMP_NAT_TABLE: RwLock<IcmpNatTable> = RwLock::new(IcmpNatTable::new());
}

pub struct TcpNatTable {
    src_to_port: std::collections::HashMap<(u8, u8, u8, u8, u16), u16>,
    port_to_entry: std::collections::HashMap<u16, NatEntry>,
    allocator: PortAllocator,
}
pub struct IcmpNatTable {
    src_to_id: std::collections::HashMap<(u8, u8, u8, u8, u16), u16>,
    id_to_entry: std::collections::HashMap<u16, NatEntry>,
    allocator: IdAllocator,
}

#[derive(Clone)]
pub struct NatEntry {
    pub src_ip: (u8, u8, u8, u8),
    pub src_port: u16,
    pub dst_ip: (u8, u8, u8, u8),
    pub dst_port: u16,
}

impl TcpNatTable {
    fn new() -> Self {
        TcpNatTable {
            src_to_port: std::collections::HashMap::new(),
            port_to_entry: std::collections::HashMap::new(),
            allocator: PortAllocator::new(),
        }
    }

    pub fn get_port(&self, src_ip: (u8, u8, u8, u8), src_port: u16) -> Option<u16> {
        self.src_to_port
            .get(&(src_ip.0, src_ip.1, src_ip.2, src_ip.3, src_port))
            .cloned()
    }

    pub fn get_entry(&self, port: u16) -> Option<&NatEntry> {
        self.port_to_entry.get(&port)
    }
    pub fn insert_entry(
        &mut self,
        src_ip: (u8, u8, u8, u8),
        src_port: u16,
        dst_ip: (u8, u8, u8, u8),
        dst_port: u16,
    ) -> u16 {
        let port = self.allocator.allocate();
        let entry = NatEntry {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        };
        self.src_to_port
            .insert((src_ip.0, src_ip.1, src_ip.2, src_ip.3, src_port), port);
        self.port_to_entry.insert(port, entry);
        port
    }
    pub fn release_entry(&mut self, port: u16) {
        if let Some(entry) = self.port_to_entry.remove(&port) {
            self.src_to_port.remove(&(
                entry.src_ip.0,
                entry.src_ip.1,
                entry.src_ip.2,
                entry.src_ip.3,
                entry.src_port,
            ));
            self.allocator.deallocate(port);
        }
    }
}

impl IcmpNatTable {
    fn new() -> Self {
        IcmpNatTable {
            src_to_id: std::collections::HashMap::new(),
            id_to_entry: std::collections::HashMap::new(),
            allocator: IdAllocator::new(),
        }
    }

    pub fn get_id(&mut self, src_ip: (u8, u8, u8, u8), src_id: u16) -> Option<u16> {
        match self
            .src_to_id
            .get(&(src_ip.0, src_ip.1, src_ip.2, src_ip.3, src_id))
            .cloned()
        {
            Some(id) => {
                self.allocator.update_vis(id);
                Some(id)
            }
            None => None,
        }
    }

    pub fn get_entry(&mut self, id: u16) -> Option<&NatEntry> {
        self.allocator.update_vis(id);
        self.id_to_entry.get(&id)
    }
    pub fn update_entry(&mut self, id: u16, dst_ip: (u8, u8, u8, u8), dst_port: u16) {
        if let Some(entry) = self.id_to_entry.get_mut(&id) {
            entry.dst_ip = dst_ip;
            entry.dst_port = dst_port;
        }
    }
    pub fn insert_entry(
        &mut self,
        src_ip: (u8, u8, u8, u8),
        src_id: u16,
        dst_ip: (u8, u8, u8, u8),
        dst_id: u16,
    ) -> u16 {
        let id = self.allocator.get_new();
        let entry = NatEntry {
            src_ip,
            src_port: src_id,
            dst_ip,
            dst_port: dst_id,
        };
        self.src_to_id
            .insert((src_ip.0, src_ip.1, src_ip.2, src_ip.3, src_id), id);
        self.id_to_entry.insert(id, entry);
        id
    }
}

struct PortAllocator {
    pre_port: u16,
    next_free: Vec<u16>,
}

// need to free manually
#[allow(unused)]
impl PortAllocator {
    fn new() -> Self {
        PortAllocator {
            pre_port: 1,
            next_free: (0..=65535)
                .map(|x: u16| x.wrapping_add(1))
                .collect::<Vec<u16>>(),
        }
    }
    pub fn allocate(&mut self) -> u16 {
        if self.pre_port == 0 {
            panic!("Run out of nat ports!");
        }
        let port = self.pre_port;
        self.pre_port = self.next_free[self.pre_port as usize];
        port
    }
    pub fn deallocate(&mut self, port: u16) {
        self.next_free[port as usize] = self.pre_port;
        self.pre_port = port;
    }
}
struct IdAllocator {
    pre_id: u16,
    next: Vec<u16>,
    prev: Vec<u16>,
}

// automatic free most unrecently used ids
impl IdAllocator {
    fn new() -> Self {
        IdAllocator {
            pre_id: 65535,
            next: (0..=65535)
                .map(|x: u16| x.wrapping_add(1))
                .collect::<Vec<u16>>(),
            prev: (0..=65535)
                .map(|x: u16| x.wrapping_sub(1))
                .collect::<Vec<u16>>(),
        }
    }
    pub fn get_new(&mut self) -> u16 {
        self.pre_id = self.next[self.pre_id as usize];
        self.pre_id
    }
    pub fn update_vis(&mut self, id: u16) {
        if id == self.pre_id {
            return;
        }
        let prev_id = self.prev[id as usize];
        let next_id = self.next[id as usize];
        self.next[prev_id as usize] = next_id;
        self.prev[next_id as usize] = prev_id;
        self.prev[id as usize] = self.pre_id;
        self.next[id as usize] = self.next[self.pre_id as usize];
        self.next[self.pre_id as usize] = id;
        self.prev[self.next[id as usize] as usize] = id;
        self.pre_id = id;
    }
}
