//! Whether an account's own group has nobody else in it.
//!
//! Ubuntu gives each account a group of its own and a login umask of 0002, so ordinary folders such as `~/.config` are group-writable
//! although only their owner is in that group. Debian's and Ubuntu's OpenSSH
//! accepts `authorized_keys` below such folders by the same rule. Anything
//! that cannot be read or is not exactly this case counts as shared.

#[cfg(target_os = "linux")]
use std::{fs::File, io::Read as _, path::Path};

/// Whether only the account `uid` is in the group `gid`.
#[cfg(target_os = "linux")]
pub(super) fn is_private(gid: u32, uid: u32) -> bool {
    let (Some(accounts), Some(groups)) = (read(Path::new("/etc/passwd")), read(Path::new("/etc/group"))) else {
        return false;
    };
    // The local files name every local member; the name service may merge in
    // members from a directory server.
    names_only_owner(&accounts, &groups, gid, uid)
        && nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(gid))
            .ok()
            .flatten()
            .is_some_and(|group| group.mem.iter().all(|member| *member == group.name))
}

/// Other systems share one group between accounts, so group write never passes.
#[cfg(not(target_os = "linux"))]
pub(super) const fn is_private(_gid: u32, _uid: u32) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn read(path: &Path) -> Option<String> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let mut text = String::new();
    let count = File::open(path)
        .ok()?
        .take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    (u64::try_from(count).ok()? <= MAX_BYTES).then_some(text)
}

/// Reads `/etc/passwd` and `/etc/group`: `gid` must be the primary group of
/// `uid` and of nobody else, carry the account's name, and list no other member.
#[cfg(any(target_os = "linux", test))]
fn names_only_owner(accounts: &str, groups: &str, gid: u32, uid: u32) -> bool {
    let mut owner = None;
    for line in accounts.lines().filter(|line| !line.is_empty()) {
        let fields = line.split(':').collect::<Vec<_>>();
        let [name, _, account, primary, ..] = fields.as_slice() else {
            return false;
        };
        let (Ok(account), Ok(primary)) = (account.parse::<u32>(), primary.parse::<u32>()) else {
            return false;
        };
        if account == uid {
            if owner.is_some() || primary != gid {
                return false;
            }
            owner = Some(*name);
        } else if primary == gid {
            return false;
        }
    }
    let Some(owner) = owner else {
        return false;
    };
    let mut found = false;
    for line in groups.lines().filter(|line| !line.is_empty()) {
        let fields = line.split(':').collect::<Vec<_>>();
        let [name, _, number, members] = fields.as_slice() else {
            return false;
        };
        let Ok(number) = number.parse::<u32>() else {
            return false;
        };
        if number == gid {
            let alone = members.split(',').all(|member| member.is_empty() || member == owner);
            if found || *name != owner || !alone {
                return false;
            }
            found = true;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::names_only_owner;

    const ACCOUNTS: &str =
        "root:x:0:0:root:/root:/bin/sh\nana:x:1000:1000:Ana,,,:/home/ana:/bin/sh\nben:x:1001:1001::/home/ben:/bin/sh\n";
    const GROUPS: &str = "root:x:0:\nusers:x:100:ana,ben\nana:x:1000:\nben:x:1001:ben\n";

    #[test]
    fn a_group_of_ones_own_without_members_is_private() {
        assert!(names_only_owner(ACCOUNTS, GROUPS, 1000, 1000));
        assert!(
            names_only_owner(ACCOUNTS, GROUPS, 1001, 1001),
            "listing the owner adds nobody"
        );
    }

    #[test]
    fn a_group_anyone_else_is_in_or_may_be_in_is_shared() {
        let cases = [
            (
                ACCOUNTS.to_owned(),
                GROUPS.replace("ana:x:1000:\n", "ana:x:1000:ben\n"),
                1000,
                "another member",
            ),
            (
                ACCOUNTS.replace("1001:1001", "1001:1000"),
                GROUPS.to_owned(),
                1000,
                "another account's primary group",
            ),
            (ACCOUNTS.to_owned(), GROUPS.to_owned(), 100, "not the primary group"),
            (
                ACCOUNTS.to_owned(),
                GROUPS.replace("ana:x", "staff:x"),
                1000,
                "a group with another name",
            ),
            (
                ACCOUNTS.to_owned(),
                GROUPS.replace("ana:x:1000:\n", ""),
                1000,
                "a group that is not local",
            ),
            (
                ACCOUNTS.to_owned(),
                format!("{GROUPS}ana:x:1000:ben\n"),
                1000,
                "two entries for one group",
            ),
            (
                format!("{ACCOUNTS}twin:x:1000:1000::/:/bin/sh\n"),
                GROUPS.to_owned(),
                1000,
                "two names for one account",
            ),
            (
                format!("{ACCOUNTS}+::::::\n"),
                GROUPS.to_owned(),
                1000,
                "accounts from a directory server",
            ),
            (
                ACCOUNTS.to_owned(),
                format!("{GROUPS}+:::\n"),
                1000,
                "groups from a directory server",
            ),
            (
                ACCOUNTS.replace("ana", "eve").replace("1000", "1002"),
                GROUPS.to_owned(),
                1000,
                "an unknown account",
            ),
            (String::new(), String::new(), 1000, "empty files"),
        ];
        for (accounts, groups, gid, why) in cases {
            assert!(!names_only_owner(&accounts, &groups, gid, 1000), "{why}");
        }
    }
}
