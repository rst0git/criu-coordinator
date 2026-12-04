// SPDX-License-Identifier: Apache-2.0
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::File,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::Command,
};

pub struct Group {
    pub members: BTreeMap<String, Member>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    id: String,
    images: PathBuf,
    #[serde(default)]
    network: String,
    // Only namespaces explicitly shared by two captures may match loopback across members.
    shared_netns: Option<String>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub fn read_group(path: &Path, member: &str) -> io::Result<Group> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Manifest {
        members: Vec<Member>,
    }

    let manifest: Manifest = serde_json::from_reader(File::open(path)?)?;
    let mut group = Group {
        members: BTreeMap::new(),
    };
    for entry in manifest.members {
        if entry.id.is_empty()
            || entry.id.contains(':')
            || Path::new(&entry.id).file_name() != Some(entry.id.as_ref())
        {
            return Err(invalid(format!("invalid member name: {}", entry.id)));
        }
        if group.members.insert(entry.id.clone(), entry).is_some() {
            return Err(invalid("duplicate group member"));
        }
    }
    if !group.members.contains_key(member) {
        return Err(invalid(format!("member {member} missing from group")));
    }
    Ok(group)
}

#[derive(Deserialize)]
struct Image<T> {
    magic: String,
    entries: Vec<T>,
}

// CRIT owns the CRIU image framing, protobuf revisions and byte-order conversion.
fn read_image<T: serde::de::DeserializeOwned>(
    dir: &Path,
    name: &str,
    magic: &str,
) -> io::Result<Vec<T>> {
    let path = dir.join(name);
    let output = Command::new("crit")
        .arg("show")
        .arg(&path)
        .arg("--nopl")
        .output()?;
    if !output.status.success() {
        return Err(invalid(format!(
            "crit failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let image: Image<T> = serde_json::from_slice(&output.stdout)?;
    if image.magic != magic {
        return Err(invalid(format!(
            "unexpected image type in {}",
            path.display()
        )));
    }
    Ok(image.entries)
}

#[derive(Deserialize)]
struct Inventory {
    #[serde(default)]
    tcp_close: bool,
    dump_criu_run_id: Option<String>,
}

#[derive(Deserialize)]
struct FileEntry {
    #[serde(rename = "type")]
    kind: String,
    isk: Option<InetSocket>,
}

#[derive(Deserialize)]
struct InetSocket {
    // Other socket protocols and states can be numeric if unknown to CRIT.
    proto: serde_json::Value,
    state: serde_json::Value,
    src_addr: Vec<IpAddr>,
    dst_addr: Vec<IpAddr>,
    src_port: u16,
    dst_port: u16,
    ns_id: Option<u32>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Scope {
    Routed(String),
    Private(String, Option<u32>),
    Shared(String),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Flow {
    scope: Scope,
    local: SocketAddr,
    peer: SocketAddr,
}

impl Flow {
    fn reverse(&self) -> Self {
        Self {
            scope: self.scope.clone(),
            local: self.peer,
            peer: self.local,
        }
    }

    fn pair(&self) -> (SocketAddr, SocketAddr) {
        (self.local.min(self.peer), self.local.max(self.peer))
    }
}

fn link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

fn flows(id: &str, member: &Member, entries: Vec<FileEntry>) -> io::Result<Vec<Flow>> {
    let mut result = Vec::new();
    let mut namespaces = HashSet::new();
    for file in entries {
        if file.kind != "INETSK" {
            continue;
        }
        let s = file
            .isk
            .ok_or_else(|| invalid("missing INET socket entry"))?;
        if s.proto != "TCP" || s.dst_port == 0 {
            continue;
        }
        if s.state != "ESTABLISHED" {
            return Err(invalid(format!(
                "member {id} has a connected TCP socket in state {}",
                s.state
            )));
        }
        let ([local], [peer]) = (&s.src_addr[..], &s.dst_addr[..]) else {
            return Err(invalid("invalid INET socket addresses"));
        };
        let (local, peer) = (local.to_canonical(), peer.to_canonical());
        if link_local(local) || link_local(peer) {
            return Err(invalid(
                "link-local TCP pairing requires a capture-time interface identity",
            ));
        }
        let scope = if local.is_loopback() || peer.is_loopback() {
            if let Some(shared) = &member.shared_netns {
                namespaces.insert(s.ns_id);
                if namespaces.len() > 1 || shared.is_empty() {
                    return Err(invalid(
                        "shared_netns requires one unambiguous capture namespace",
                    ));
                }
                Scope::Shared(shared.clone())
            } else {
                Scope::Private(id.to_owned(), s.ns_id)
            }
        } else {
            Scope::Routed(member.network.clone())
        };
        result.push(Flow {
            scope,
            local: SocketAddr::new(local, s.src_port),
            peer: SocketAddr::new(peer, s.dst_port),
        });
    }
    Ok(result)
}

fn rules(
    target: &str,
    sockets: &[(String, Flow)],
) -> io::Result<BTreeSet<(SocketAddr, SocketAddr)>> {
    let mut index = HashSet::new();
    for (_, flow) in sockets {
        if flow.local == flow.peer || !index.insert(flow) {
            return Err(invalid(format!(
                "ambiguous TCP connection {} to {}",
                flow.local, flow.peer
            )));
        }
    }
    let mut decisions = HashMap::new();
    let mut keep = BTreeSet::new();
    for (_, flow) in sockets.iter().filter(|(owner, _)| owner == target) {
        let preserve = index.contains(&flow.reverse());
        let pair = flow.pair();
        // An address rule would affect both sockets even across private namespaces.
        if decisions
            .insert(pair, preserve)
            .is_some_and(|previous| previous != preserve)
        {
            return Err(invalid(
                "identical endpoints require different restore decisions",
            ));
        }
        if preserve {
            keep.insert(pair);
        }
    }
    Ok(keep)
}

pub fn write_config(group_path: &Path, target: &str, mut out: impl Write) -> io::Result<()> {
    let group = read_group(group_path, target)?;
    let mut sockets = Vec::new();
    let mut dirs = HashSet::new();
    let mut captures = HashSet::new();
    let base = group_path.parent().unwrap_or(Path::new("."));
    for (id, member) in &group.members {
        let dir = base.join(&member.images).canonicalize()?;
        if !dirs.insert(dir.clone()) {
            return Err(invalid(format!(
                "checkpoint directory listed twice: {}",
                dir.display()
            )));
        }
        let inventory = read_image::<Inventory>(&dir, "inventory.img", "INVENTORY")?;
        let [inv] = &inventory[..] else {
            return Err(invalid("expected exactly one checkpoint inventory record"));
        };
        if inv.tcp_close {
            return Err(invalid(format!(
                "member {id} was captured with --tcp-close"
            )));
        }
        if let Some(run_id) = &inv.dump_criu_run_id {
            if !captures.insert(run_id.clone()) {
                return Err(invalid(format!("checkpoint listed twice: {run_id}")));
            }
        }
        let entries = read_image(&dir, "files.img", "FILES")?;
        sockets.extend(
            flows(id, member, entries)?
                .into_iter()
                .map(|f| (id.clone(), f)),
        );
    }
    let keep = rules(target, &sockets)?;
    writeln!(out, "tcp-close")?;
    for (a, b) in keep {
        writeln!(out, "tcp-preserve-between {a},{b}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_scope_and_ambiguous_tuples() {
        let flow = Flow {
            scope: Scope::Private("a".into(), Some(1)),
            local: "127.0.0.1:4000".parse().unwrap(),
            peer: "127.0.0.1:5000".parse().unwrap(),
        };
        let mut other = flow.reverse();
        other.scope = Scope::Private("b".into(), Some(1));
        let mut sockets = vec![("a".into(), flow.clone()), ("b".into(), other)];
        assert!(rules("a", &sockets).unwrap().is_empty());
        sockets.push(("a".into(), flow.reverse()));
        assert_eq!(rules("a", &sockets).unwrap().len(), 1);
        sockets.push(("a".into(), flow.clone()));
        assert!(rules("a", &sockets).is_err());
    }
}
