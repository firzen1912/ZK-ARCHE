use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Command, Stdio};

#[test]
fn signed_multi_device_logins() {
    let dir = std::env::temp_dir().join(format!("zkead-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let command = |args: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_zkead"));
        c.current_dir(&dir).args(args.split_whitespace());
        c
    };
    let run = |args: &str| {
        let out = command(args).output().unwrap();
        assert!(
            out.status.success(),
            "{args}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run("owner --key owner --pub pub");
    run("policy --owner-key owner --role-list 1,2 --out policy");
    run("keygen --cred random --key private");
    let example = zk_ead3::testkeys::bytes(zk_ead3::testkeys::CRED_I);
    let generated = std::fs::read(dir.join("random")).unwrap();
    assert_eq!(generated.len(), example.len());
    assert_eq!(&generated[..34], &example[..34]);
    for i in 1..=3 {
        run(&format!("keygen --cred c{i} --key k{i} --kid 0{i}"));
        run(&format!(
            "enroll --owner-key owner --role {i} --secret s{i} --record r{i} --cred-i c{i}"
        ));
    }
    let check = |workers: &str, records: &str, cases: &[(usize, usize, bool)]| {
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let timing = if records.contains(',') {
            "--timing-csv timing.csv"
        } else {
            ""
        };
        let mut server = command(&format!(
            "serve {addr} {workers} --count {} --policy policy --owner-pub pub --record {records} {timing}",
            cases.len()
        ))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        let mut ready = String::new();
        BufReader::new(server.stderr.as_mut().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert!(ready.starts_with("serving on"), "{ready}");
        let login = |&(i, s, ok): &(usize, usize, bool)| {
            let csv = run(&format!(
                "connect {addr} --cred-i c{i} --key k{i} --secret s{s} --owner-pub pub"
            ));
            assert_eq!(
                csv.lines().nth(1).unwrap().split(',').nth(4),
                Some(if ok { "1" } else { "0" }),
                "{csv}"
            );
        };
        if workers.is_empty() {
            cases.iter().for_each(login);
        } else {
            let barrier = &std::sync::Barrier::new(cases.len());
            std::thread::scope(|scope| {
                let clients: Vec<_> = cases
                    .iter()
                    .map(|case| {
                        scope.spawn(move || {
                            barrier.wait();
                            login(case);
                        })
                    })
                    .collect();
                for client in clients {
                    client.join().unwrap();
                }
            });
        }
        let out = server.wait_with_output().unwrap();
        assert!(out.status.success());
        let csv = String::from_utf8(out.stdout).unwrap();
        assert_eq!(csv.lines().count(), cases.len() + 1);
        let mut ids: Vec<usize> = csv
            .lines()
            .skip(1)
            .map(|row| {
                assert_eq!(row.split(',').count(), 15, "{row}");
                row.split(',').nth(1).unwrap().parse().unwrap()
            })
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, (0..cases.len()).collect::<Vec<_>>());
        // Last column: kid of the record each login matched (empty when rejected).
        assert_eq!(
            csv.lines().next().unwrap().split(',').next_back(),
            Some("kid")
        );
        let mut kids: Vec<String> = csv
            .lines()
            .skip(1)
            .map(|row| row.split(',').next_back().unwrap().to_string())
            .collect();
        let mut want: Vec<String> = cases
            .iter()
            .map(|&(i, _, ok)| if ok { format!("0{i}") } else { String::new() })
            .collect();
        kids.sort();
        want.sort();
        assert_eq!(kids, want, "{csv}");
        for (row, &(_, _, ok)) in csv.lines().skip(1).zip(cases) {
            assert_eq!(
                row.split(',').nth(4),
                Some(if ok { "1" } else { "0" }),
                "{row}"
            );
        }
    };
    // Records live on the gateway. Try another device's opening, then only its record.
    check(
        "",
        "r1,r2,r3",
        &[(1, 1, true), (2, 2, true), (3, 3, false), (1, 2, false)],
    );
    let timings = std::fs::read_to_string(dir.join("timing.csv")).unwrap();
    assert_eq!(timings.lines().count(), 5);
    assert!(timings.starts_with("run,peer,accepted_us,start_us,end_us,queue_us,kid\n"));
    let mut kids: Vec<&str> = timings
        .lines()
        .skip(1)
        .map(|r| r.rsplit(',').next().unwrap())
        .collect();
    kids.sort_unstable();
    assert_eq!(kids, ["", "", "01", "02"]);
    for row in timings.lines().skip(1) {
        let t: Vec<u64> = row
            .split(',')
            .skip(2)
            .take(4)
            .map(|n| n.parse().unwrap())
            .collect();
        assert!(t[0] <= t[1] && t[1] <= t[2]);
        assert!((t[1] - t[0]).abs_diff(t[3]) <= 1);
    }
    check("", "r1", &[(1, 1, true), (2, 2, false)]);
    check(
        "--workers 4",
        "r1,r2",
        &[(1, 1, true), (2, 2, true)].repeat(4),
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("timing.csv"))
            .unwrap()
            .lines()
            .count(),
        9
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn idle_client_does_not_block_login() {
    use std::time::{Duration, Instant};
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let bin = env!("CARGO_BIN_EXE_zkead");
    let mut server = Command::new(bin)
        .args(["serve", &addr, "--workers", "4", "--count", "2"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(server.stderr.as_mut().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert!(ready.starts_with("serving on"), "{ready}");
    let idle = std::net::TcpStream::connect(&addr).unwrap();
    let slow = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        drop(idle);
    });
    let start = Instant::now();
    let login = Command::new(bin).args(["connect", &addr]).output().unwrap();
    let elapsed = start.elapsed();
    slow.join().unwrap();
    let out = server.wait_with_output().unwrap();
    assert!(out.status.success() && login.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("server,1,edhoc,0,1,"));
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}
