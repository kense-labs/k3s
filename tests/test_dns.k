import std;
import json;
import k3s from "..";
import k3s.src.infrastructure.pod_wire;
import k3s.src.infrastructure.cri_runtime;
import k3s.src.domain.workload_ctx;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import k3s.src.infrastructure.schema;
import k3s.src.infrastructure.net_services;
import k3s.src.application.apiserver_service;
import k3s.src.domain.config_ctx;

fn check(db: const kboot_orm::Db&, prefix: const u8[:], kind: u8, rc: u8, port: i64) {
    let header: u8[12] = [12,34,0,0,0,1,0,0,0,0,0,0];
    var target: u8[>..] = [];
    for label in ["web","default","svc","cluster","local"] {
        target.push(label.len as! u8); target.append(label);
    }
    target.push(0);
    var q: u8[>..] = []; var ans: u8[>..] = [];
    q.append(header[..]); q.append(prefix); q.append(target[..]);
    q.push(0); q.push(kind); q.push(0); q.push(1);
    assert(net_services::build_dns_response(db,q[..],ans));
    let p = q.len;
    assert(ans[0] == 12 && ans[1] == 34 && ans[2] == 128 && (ans[3] & 15) == rc);
    assert(ans[12..p] == q[12..]);
    if port > 0 {
        assert(ans[7] == 1 && ans.len == p+18+target.len && ans[p+3] == 33);
        assert(ans[p+11] == 6+target.len && ans[p+18..] == target[..]);
        assert((ans[p+16] as i64)*256+ans[p+17] == port);
    } else if rc == 0 && kind == 1 && prefix.len == 0 {
        let expected: u8[4] = [10,43,0,10];
        assert(ans[7] == 1 && ans[p+12..] == expected[..]);
    } else if rc == 2 {
        assert(ans[7] == 0 && ans[9] == 0 && ans.len == p);
    } else {
        // RFC 2308 negative caching: NXDOMAIN / NODATA carry 1 cluster SOA authority RR.
        assert(ans[7] == 0 && ans[9] == 1 && ans.len > p);
    }
    assert(!net_services::build_dns_response(db,q[..p-1],ans));
}

fn policy_check(policy: const u8[:], deployment: bool, accepted: bool) {
    let raw = str("{\"containers\":[{\"name\":\"dns\",\"image\":\"demo\"}]",policy,"}");
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let spec, err = json::parse(raw[..],nodes,buf);
    assert(err.len == 0);
    var c = pod_wire::Container { .. };
    assert(pod_wire::container(spec,c,deployment) == accepted);
    if !accepted { return; }
    var pod = workload_ctx::PodAggregate { ns: "work", name: "dns", extra: c.extra[..], .. };
    var msg: u8[>..] = []; var dns: u8[>..] = []; var token: u8[>..] = [];
    cri_runtime::sandbox_config(pod,msg);
    let cluster = pod_wire::field(spec,"dnsPolicy") != "Default";
    assert(cri_runtime::value(msg[..],4,dns));
    if cluster {
        assert(cri_runtime::value(dns[..],1,token) && token[..] == "10.43.0.10");
        assert(cri_runtime::value(dns[..],2,token) && token[..] == "work.svc.cluster.local");
        var legacy_msg: u8[>..] = []; var legacy_dns: u8[>..] = []; var legacy_ns: u8[>..] = [];
        cri_runtime::sandbox_config(pod,legacy_msg,"10.43.0.2");
        assert(cri_runtime::value(legacy_msg[..],4,legacy_dns) && cri_runtime::value(legacy_dns[..],1,legacy_ns) && legacy_ns[..] == "10.43.0.2");
    } else {
        assert(cri_runtime::value(dns[..],1,token) && token[..] != "10.43.0.10");
        assert(!cri_runtime::value(dns[..],2,token));
    }
    var out: u8[>..] = [];
    out.append("{\"containers\":[{\"image\":\"demo\"");
    pod_wire::append_spec_tail(c.command[..],c.args[..],c.env[..],0,0,c.security,c.extra[..],out);
    out.push('}');
    var n: json::Node[>..] = []; var b: u8[>..] = [];
    let restored, failure = json::parse(out[..],n,b);
    assert(failure.len == 0 && pod_wire::field(restored,"dnsPolicy") == pod_wire::field(spec,"dnsPolicy"));
}

fn main() {
    for deployment in [true,false] {
        policy_check("",deployment,true);
        policy_check(",\"dnsPolicy\":\"Default\"",deployment,true);
        policy_check(",\"dnsPolicy\":\"ClusterFirst\"",deployment,true);
        policy_check(",\"dnsPolicy\":\"bogus\"",deployment,false);
        policy_check(",\"dnsConfig\":{}",deployment,false);
    }
    var db, err = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(err));
    defer kboot_orm::db_close(db);
    let udp = "\x04_dns\x04_UDP";
    let tcp = "\x05_http\x04_tcp";
    check(db,udp,33,2,0);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    check(db,udp,33,3,0);
    var svc = config_ctx::ServiceAggregate { .. };
    var hub = kboot_realtime::WakeHub { .. };
    let corr = kboot_ddd::correlation_new("user","admin","cluster");
    let ports = "[{\"name\":\"dns\",\"protocol\":\"UDP\",\"port\":53,\"targetPort\":1053},{\"name\":\"http\",\"protocol\":\"TCP\",\"port\":9153,\"targetPort\":8080}]";
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_service_ext(db,hub,"default","web","ClusterIP",53,1053,0,"dns","app","web",corr,svc,"{}","{}",1,ports)));
    check(db,"",1,0,0);
    check(db,"",28,0,0);
    check(db,udp,33,0,53);
    check(db,tcp,33,0,9153);
    check(db,udp,1,0,0);
    check(db,"\x04_dns\x04_tcp",33,3,0);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"UPDATE k3s_services SET ports_json='',port_name='http',port=80 WHERE name='web'")));
    check(db,tcp,33,0,80);
    check(db,udp,33,3,0);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"DELETE FROM k3s_services WHERE name='web'")));
    check(db,tcp,33,3,0);
    // Standard kube-system/kube-dns service at slot 1 (10.43.0.10) serves A and UDP/TCP SRV.
    let kdns_ports = "[{\"name\":\"dns\",\"protocol\":\"UDP\",\"port\":53,\"targetPort\":53},{\"name\":\"dns-tcp\",\"protocol\":\"TCP\",\"port\":53,\"targetPort\":53}]";
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_service_ext(db,hub,"kube-system","kube-dns","ClusterIP",53,53,0,"dns","k8s-app","kube-dns",corr,svc,"{}","{}",1,kdns_ports)));
    var kq: u8[>..] = []; var kans: u8[>..] = [];
    let hdr: u8[12] = [0xab,0xcd,1,0,0,1,0,0,0,0,0,0];
    kq.append(hdr[..]);
    for lbl in ["kube-dns","kube-system","svc","cluster","local"] { kq.push(lbl.len as! u8); kq.append(lbl); }
    kq.push(0); kq.push(0); kq.push(1); kq.push(0); kq.push(1);
    assert(net_services::build_dns_response(db,kq[..],kans));
    let kdns_ip: u8[4] = [10,43,0,10];
    assert(kans[7] == 1 && kans[kq.len+12..] == kdns_ip[..]);
    // Pod DNS (<a-b-c-d>.<ns>.pod.cluster.local) and Reverse PTR (*.in-addr.arpa)
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"INSERT INTO k3s_pods (id,namespace,name,image,run_uid,run_gid,non_root,deny_escalation,read_only_root,phase,pod_ip,created_at_ms,updated_at_ms) VALUES ('pod_dns_1','default','app-1','demo',0,0,0,0,0,'Running','10.88.0.2',1,1)")));
    var pq: u8[>..] = []; var pans: u8[>..] = [];
    pq.append(hdr[..]);
    for lbl in ["10-88-0-2","default","pod","cluster","local"] { pq.push(lbl.len as! u8); pq.append(lbl); }
    pq.push(0); pq.push(0); pq.push(1); pq.push(0); pq.push(1);
    assert(net_services::build_dns_response(db,pq[..],pans));
    let pod_ip: u8[4] = [10,88,0,2];
    assert((pans[3] & 15) == 0 && pans[7] == 1 && pans[pq.len+12..] == pod_ip[..]);
    // Reverse PTR for Service 10.43.0.10 -> kube-dns.kube-system.svc.cluster.local.
    var rq: u8[>..] = []; var rans: u8[>..] = [];
    rq.append(hdr[..]);
    for lbl in ["10","0","43","10","in-addr","arpa"] { rq.push(lbl.len as! u8); rq.append(lbl); }
    rq.push(0); rq.push(0); rq.push(12); rq.push(0); rq.push(1);
    assert(net_services::build_dns_response(db,rq[..],rans));
    assert((rans[3] & 15) == 0 && rans[7] == 1 && rans[rq.len+3] == 12);
    assert(find(rans[rq.len+12..], "kube-dns") >= 0);
    // Reverse PTR for Pod 10.88.0.2 -> 10-88-0-2.default.pod.cluster.local.
    var prq: u8[>..] = []; var prans: u8[>..] = [];
    prq.append(hdr[..]);
    for lbl in ["2","0","88","10","in-addr","arpa"] { prq.push(lbl.len as! u8); prq.append(lbl); }
    prq.push(0); prq.push(0); prq.push(12); prq.push(0); prq.push(1);
    assert(net_services::build_dns_response(db,prq[..],prans));
    assert((prans[3] & 15) == 0 && prans[7] == 1 && find(prans[prq.len+12..], "10-88-0-2") >= 0);
    // Reverse PTR for missing IP -> NXDOMAIN
    var mrq: u8[>..] = []; var mrans: u8[>..] = [];
    mrq.append(hdr[..]);
    for lbl in ["99","0","43","10","in-addr","arpa"] { mrq.push(lbl.len as! u8); mrq.append(lbl); }
    mrq.push(0); mrq.push(0); mrq.push(12); mrq.push(0); mrq.push(1);
    assert(net_services::build_dns_response(db,mrq[..],mrans));
    assert((mrans[3] & 15) == 3 && mrans[7] == 0);
    print("PASS native DNS named TCP/UDP SRV, A, Pod DNS, Reverse PTR, NODATA, NXDOMAIN, SERVFAIL and 10.43.0.10 kube-dns");
}
