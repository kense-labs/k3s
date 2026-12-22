// Auto-generated from k8s.io/api@v0.37.3 + k8s.io/apimachinery@v0.37.3 generated.proto
// Pure-K Kubernetes application/vnd.kubernetes.protobuf -> JSON transcoder.
namespace k8s_proto;

import std;
import json;
import base64;
import krun_client.wire;
import src.interfaces.api_write;

const K_NONE: i32 = 0;
const K_STR: i32 = 1;
const K_BYTES: i32 = 2;
const K_INT: i32 = 3;
const K_UINT: i32 = 4;
const K_SINT: i32 = 5;
const K_BOOL: i32 = 6;
const K_FLOAT: i32 = 7;
const K_MSG: i32 = 8;
const K_INLINE: i32 = 9;
const K_QUANTITY: i32 = 10;
const K_INTSTR: i32 = 11;
const K_TIME: i32 = 12;
const K_DURATION: i32 = 13;
const K_RAW_EXT: i32 = 14;
const K_MAP_SS: i32 = 15;
const K_MAP_SB: i32 = 16;
const K_MAP_SQ: i32 = 17;
const K_MAP_SM: i32 = 18;
const K_MAP_ST: i32 = 19;

struct FieldDef {
    name: const u8[:] = "",
    kind: i32 = 0,
    sub: i32 = 0,
    rep: bool = false,
    omit: bool = false,
}

fn root_msg_id(api_ver: const u8[:], kind: const u8[:]) -> i32 {
    if kind == "Pod" && (api_ver == "v1" || api_ver.len == 0) { return 1; }
    if kind == "Service" && (api_ver == "v1" || api_ver.len == 0) { return 2; }
    if kind == "Namespace" && (api_ver == "v1" || api_ver.len == 0) { return 3; }
    if kind == "Node" && (api_ver == "v1" || api_ver.len == 0) { return 4; }
    if kind == "ConfigMap" && (api_ver == "v1" || api_ver.len == 0) { return 5; }
    if kind == "Secret" && (api_ver == "v1" || api_ver.len == 0) { return 6; }
    if kind == "ServiceAccount" && (api_ver == "v1" || api_ver.len == 0) { return 7; }
    if kind == "Endpoints" && (api_ver == "v1" || api_ver.len == 0) { return 8; }
    if kind == "Event" && (api_ver == "v1" || api_ver.len == 0) { return 9; }
    if kind == "ReplicationController" && (api_ver == "v1" || api_ver.len == 0) { return 10; }
    if kind == "LimitRange" && (api_ver == "v1" || api_ver.len == 0) { return 11; }
    if kind == "ResourceQuota" && (api_ver == "v1" || api_ver.len == 0) { return 12; }
    if kind == "PersistentVolume" && (api_ver == "v1" || api_ver.len == 0) { return 13; }
    if kind == "PersistentVolumeClaim" && (api_ver == "v1" || api_ver.len == 0) { return 14; }
    if kind == "PodTemplate" && (api_ver == "v1" || api_ver.len == 0) { return 15; }
    if kind == "Binding" && (api_ver == "v1" || api_ver.len == 0) { return 16; }
    if kind == "Deployment" && (api_ver == "apps/v1" || api_ver.len == 0) { return 17; }
    if kind == "ReplicaSet" && (api_ver == "apps/v1" || api_ver.len == 0) { return 18; }
    if kind == "DaemonSet" && (api_ver == "apps/v1" || api_ver.len == 0) { return 19; }
    if kind == "StatefulSet" && (api_ver == "apps/v1" || api_ver.len == 0) { return 20; }
    if kind == "ControllerRevision" && (api_ver == "apps/v1" || api_ver.len == 0) { return 21; }
    if kind == "Job" && (api_ver == "batch/v1" || api_ver.len == 0) { return 22; }
    if kind == "CronJob" && (api_ver == "batch/v1" || api_ver.len == 0) { return 23; }
    if kind == "Role" && (api_ver == "rbac.authorization.k8s.io/v1" || api_ver.len == 0) { return 24; }
    if kind == "RoleBinding" && (api_ver == "rbac.authorization.k8s.io/v1" || api_ver.len == 0) { return 25; }
    if kind == "ClusterRole" && (api_ver == "rbac.authorization.k8s.io/v1" || api_ver.len == 0) { return 26; }
    if kind == "ClusterRoleBinding" && (api_ver == "rbac.authorization.k8s.io/v1" || api_ver.len == 0) { return 27; }
    if kind == "Ingress" && (api_ver == "networking.k8s.io/v1" || api_ver.len == 0) { return 28; }
    if kind == "IngressClass" && (api_ver == "networking.k8s.io/v1" || api_ver.len == 0) { return 29; }
    if kind == "NetworkPolicy" && (api_ver == "networking.k8s.io/v1" || api_ver.len == 0) { return 30; }
    if kind == "IPAddress" && (api_ver == "networking.k8s.io/v1" || api_ver.len == 0) { return 31; }
    if kind == "ServiceCIDR" && (api_ver == "networking.k8s.io/v1" || api_ver.len == 0) { return 32; }
    if kind == "PodDisruptionBudget" && (api_ver == "policy/v1" || api_ver.len == 0) { return 33; }
    if kind == "Eviction" && (api_ver == "policy/v1" || api_ver.len == 0) { return 34; }
    if kind == "Lease" && (api_ver == "coordination.k8s.io/v1" || api_ver.len == 0) { return 35; }
    if kind == "PriorityClass" && (api_ver == "scheduling.k8s.io/v1" || api_ver.len == 0) { return 36; }
    if kind == "EndpointSlice" && (api_ver == "discovery.k8s.io/v1" || api_ver.len == 0) { return 37; }
    if kind == "Scale" && (api_ver == "autoscaling/v1" || api_ver.len == 0) { return 38; }
    if kind == "HorizontalPodAutoscaler" && (api_ver == "autoscaling/v1" || api_ver.len == 0) { return 39; }
    if kind == "HorizontalPodAutoscaler" && (api_ver == "autoscaling/v2" || api_ver.len == 0) { return 40; }
    if kind == "ValidatingWebhookConfiguration" && (api_ver == "admissionregistration.k8s.io/v1" || api_ver.len == 0) { return 41; }
    if kind == "MutatingWebhookConfiguration" && (api_ver == "admissionregistration.k8s.io/v1" || api_ver.len == 0) { return 42; }
    if kind == "ValidatingAdmissionPolicy" && (api_ver == "admissionregistration.k8s.io/v1" || api_ver.len == 0) { return 43; }
    if kind == "ValidatingAdmissionPolicyBinding" && (api_ver == "admissionregistration.k8s.io/v1" || api_ver.len == 0) { return 44; }
    if kind == "MutatingAdmissionPolicy" && (api_ver == "admissionregistration.k8s.io/v1" || api_ver.len == 0) { return 45; }
    if kind == "MutatingAdmissionPolicyBinding" && (api_ver == "admissionregistration.k8s.io/v1" || api_ver.len == 0) { return 46; }
    if kind == "TokenRequest" && (api_ver == "authentication.k8s.io/v1" || api_ver.len == 0) { return 47; }
    if kind == "TokenReview" && (api_ver == "authentication.k8s.io/v1" || api_ver.len == 0) { return 48; }
    if kind == "SelfSubjectReview" && (api_ver == "authentication.k8s.io/v1" || api_ver.len == 0) { return 49; }
    if kind == "SubjectAccessReview" && (api_ver == "authorization.k8s.io/v1" || api_ver.len == 0) { return 50; }
    if kind == "SelfSubjectAccessReview" && (api_ver == "authorization.k8s.io/v1" || api_ver.len == 0) { return 51; }
    if kind == "SelfSubjectRulesReview" && (api_ver == "authorization.k8s.io/v1" || api_ver.len == 0) { return 52; }
    if kind == "LocalSubjectAccessReview" && (api_ver == "authorization.k8s.io/v1" || api_ver.len == 0) { return 53; }
    if kind == "StorageClass" && (api_ver == "storage.k8s.io/v1" || api_ver.len == 0) { return 54; }
    if kind == "VolumeAttachment" && (api_ver == "storage.k8s.io/v1" || api_ver.len == 0) { return 55; }
    if kind == "VolumeAttributesClass" && (api_ver == "storage.k8s.io/v1" || api_ver.len == 0) { return 56; }
    if kind == "CSIDriver" && (api_ver == "storage.k8s.io/v1" || api_ver.len == 0) { return 57; }
    if kind == "CSINode" && (api_ver == "storage.k8s.io/v1" || api_ver.len == 0) { return 58; }
    if kind == "CSIStorageCapacity" && (api_ver == "storage.k8s.io/v1" || api_ver.len == 0) { return 59; }
    if kind == "Event" && (api_ver == "events.k8s.io/v1" || api_ver.len == 0) { return 60; }
    if kind == "CertificateSigningRequest" && (api_ver == "certificates.k8s.io/v1" || api_ver.len == 0) { return 61; }
    if kind == "ClusterTrustBundle" && (api_ver == "certificates.k8s.io/v1" || api_ver.len == 0) { return 62; }
    if kind == "PodCertificateRequest" && (api_ver == "certificates.k8s.io/v1" || api_ver.len == 0) { return 63; }
    if kind == "ClusterTrustBundle" && (api_ver == "certificates.k8s.io/v1beta1" || api_ver.len == 0) { return 64; }
    if kind == "StorageVersionMigration" && (api_ver == "storagemigration.k8s.io/v1" || api_ver.len == 0) { return 65; }
    if kind == "DeviceClass" && (api_ver == "resource.k8s.io/v1" || api_ver.len == 0) { return 66; }
    if kind == "ResourceClaim" && (api_ver == "resource.k8s.io/v1" || api_ver.len == 0) { return 67; }
    if kind == "ResourceClaimTemplate" && (api_ver == "resource.k8s.io/v1" || api_ver.len == 0) { return 68; }
    if kind == "ResourceSlice" && (api_ver == "resource.k8s.io/v1" || api_ver.len == 0) { return 69; }
    if kind == "FlowSchema" && (api_ver == "flowcontrol.apiserver.k8s.io/v1" || api_ver.len == 0) { return 70; }
    if kind == "PriorityLevelConfiguration" && (api_ver == "flowcontrol.apiserver.k8s.io/v1" || api_ver.len == 0) { return 71; }
    if kind == "CustomResourceDefinition" && (api_ver == "apiextensions.k8s.io/v1" || api_ver.len == 0) { return 72; }
    if kind == "APIService" && (api_ver == "apiregistration.k8s.io/v1" || api_ver.len == 0) { return 73; }
    if kind == "RuntimeClass" && (api_ver == "node.k8s.io/v1" || api_ver.len == 0) { return 74; }
    if kind == "DeleteOptions" && (api_ver == "v1" || api_ver.len == 0) { return 75; }
    if kind == "DeleteOptions" && (api_ver == "meta.k8s.io/v1" || api_ver.len == 0) { return 75; }
    if kind == "Pod" { return 1; }
    if kind == "Service" { return 2; }
    if kind == "Namespace" { return 3; }
    if kind == "Node" { return 4; }
    if kind == "ConfigMap" { return 5; }
    if kind == "Secret" { return 6; }
    if kind == "ServiceAccount" { return 7; }
    if kind == "Endpoints" { return 8; }
    if kind == "ReplicationController" { return 10; }
    if kind == "LimitRange" { return 11; }
    if kind == "ResourceQuota" { return 12; }
    if kind == "PersistentVolume" { return 13; }
    if kind == "PersistentVolumeClaim" { return 14; }
    if kind == "PodTemplate" { return 15; }
    if kind == "Binding" { return 16; }
    if kind == "Deployment" { return 17; }
    if kind == "ReplicaSet" { return 18; }
    if kind == "DaemonSet" { return 19; }
    if kind == "StatefulSet" { return 20; }
    if kind == "ControllerRevision" { return 21; }
    if kind == "Job" { return 22; }
    if kind == "CronJob" { return 23; }
    if kind == "Role" { return 24; }
    if kind == "RoleBinding" { return 25; }
    if kind == "ClusterRole" { return 26; }
    if kind == "ClusterRoleBinding" { return 27; }
    if kind == "Ingress" { return 28; }
    if kind == "IngressClass" { return 29; }
    if kind == "NetworkPolicy" { return 30; }
    if kind == "IPAddress" { return 31; }
    if kind == "ServiceCIDR" { return 32; }
    if kind == "PodDisruptionBudget" { return 33; }
    if kind == "Eviction" { return 34; }
    if kind == "Lease" { return 35; }
    if kind == "PriorityClass" { return 36; }
    if kind == "EndpointSlice" { return 37; }
    if kind == "Scale" { return 38; }
    if kind == "ValidatingWebhookConfiguration" { return 41; }
    if kind == "MutatingWebhookConfiguration" { return 42; }
    if kind == "ValidatingAdmissionPolicy" { return 43; }
    if kind == "ValidatingAdmissionPolicyBinding" { return 44; }
    if kind == "MutatingAdmissionPolicy" { return 45; }
    if kind == "MutatingAdmissionPolicyBinding" { return 46; }
    if kind == "TokenRequest" { return 47; }
    if kind == "TokenReview" { return 48; }
    if kind == "SelfSubjectReview" { return 49; }
    if kind == "SubjectAccessReview" { return 50; }
    if kind == "SelfSubjectAccessReview" { return 51; }
    if kind == "SelfSubjectRulesReview" { return 52; }
    if kind == "LocalSubjectAccessReview" { return 53; }
    if kind == "StorageClass" { return 54; }
    if kind == "VolumeAttachment" { return 55; }
    if kind == "VolumeAttributesClass" { return 56; }
    if kind == "CSIDriver" { return 57; }
    if kind == "CSINode" { return 58; }
    if kind == "CSIStorageCapacity" { return 59; }
    if kind == "CertificateSigningRequest" { return 61; }
    if kind == "PodCertificateRequest" { return 63; }
    if kind == "StorageVersionMigration" { return 65; }
    if kind == "DeviceClass" { return 66; }
    if kind == "ResourceClaim" { return 67; }
    if kind == "ResourceClaimTemplate" { return 68; }
    if kind == "ResourceSlice" { return 69; }
    if kind == "FlowSchema" { return 70; }
    if kind == "PriorityLevelConfiguration" { return 71; }
    if kind == "CustomResourceDefinition" { return 72; }
    if kind == "APIService" { return 73; }
    if kind == "RuntimeClass" { return 74; }
    if kind == "DeleteOptions" { return 75; }
    return 0;
}

struct FieldRow {
    fnum: u32 = 0,
    name: const u8[:] = "",
    kind: i32 = 0,
    sub: i32 = 0,
    rep: bool = false,
    omit: bool = false,
}

let MSG_START: i32[505] = [0, 0, 3, 6, 9, 12, 16, 21, 25, 27, 42, 45, 47, 50, 53, 56, 58, 60, 63, 66, 69, 72, 75, 78, 81, 83, 86, 89, 92, 95, 97, 99, 101, 104, 107, 109, 111, 116, 120, 123, 126, 129, 131, 133, 136, 138, 140, 142, 145, 148, 150, 153, 156, 159, 162, 170, 173, 176, 178, 181, 186, 201, 204, 206, 209, 211, 214, 216, 219, 221, 223, 226, 229, 232, 235, 239, 245, 260, 303, 325, 345, 347, 348, 350, 358, 372, 379, 380, 383, 385, 387, 391, 397, 398, 401, 403, 413, 417, 426, 435, 437, 445, 454, 458, 465, 470, 480, 491, 501, 518, 529, 537, 540, 545, 549, 552, 553, 557, 558, 560, 564, 565, 566, 567, 571, 577, 584, 592, 596, 597, 599, 603, 608, 613, 619, 630, 642, 649, 652, 656, 663, 666, 670, 672, 674, 678, 679, 685, 689, 691, 692, 696, 697, 700, 704, 715, 716, 717, 719, 721, 729, 731, 733, 743, 748, 750, 751, 753, 756, 757, 760, 762, 772, 776, 777, 780, 781, 787, 791, 798, 799, 800, 802, 804, 810, 817, 819, 844, 846, 858, 861, 866, 868, 871, 872, 880, 881, 882, 885, 888, 889, 891, 898, 899, 900, 915, 917, 919, 923, 926, 932, 933, 934, 940, 945, 949, 950, 951, 957, 959, 960, 972, 974, 976, 980, 982, 983, 987, 991, 996, 1002, 1003, 1005, 1006, 1008, 1011, 1015, 1021, 1023, 1025, 1027, 1033, 1038, 1040, 1045, 1047, 1049, 1050, 1055, 1056, 1057, 1057, 1063, 1065, 1067, 1069, 1071, 1073, 1074, 1079, 1081, 1083, 1087, 1090, 1092, 1095, 1098, 1104, 1106, 1112, 1118, 1121, 1123, 1125, 1127, 1132, 1136, 1138, 1140, 1141, 1145, 1148, 1152, 1153, 1157, 1166, 1168, 1169, 1173, 1175, 1177, 1179, 1182, 1184, 1188, 1190, 1193, 1194, 1200, 1202, 1203, 1204, 1207, 1210, 1214, 1221, 1224, 1225, 1238, 1240, 1241, 1242, 1245, 1250, 1254, 1256, 1261, 1267, 1276, 1278, 1284, 1287, 1292, 1302, 1307, 1310, 1313, 1315, 1317, 1325, 1327, 1334, 1337, 1348, 1373, 1377, 1379, 1381, 1383, 1385, 1387, 1389, 1391, 1393, 1396, 1401, 1402, 1404, 1407, 1409, 1412, 1415, 1416, 1420, 1425, 1426, 1427, 1429, 1432, 1434, 1436, 1438, 1440, 1442, 1445, 1447, 1449, 1450, 1453, 1456, 1459, 1460, 1461, 1464, 1466, 1468, 1471, 1473, 1477, 1480, 1482, 1484, 1487, 1489, 1493, 1497, 1499, 1501, 1502, 1503, 1504, 1506, 1508, 1509, 1515, 1516, 1517, 1520, 1523, 1525, 1527, 1530, 1532, 1540, 1542, 1545, 1549, 1551, 1552, 1556, 1561, 1563, 1565, 1566, 1568, 1574, 1575, 1577, 1580, 1585, 1587, 1590, 1595, 1598, 1603, 1604, 1606, 1608, 1610, 1615, 1617, 1621, 1625, 1627, 1629, 1635, 1637, 1639, 1640, 1647, 1648, 1651, 1654, 1657, 1660, 1662, 1664, 1665, 1668, 1670, 1674, 1676, 1679, 1682, 1685, 1687, 1695, 1703, 1714, 1717, 1720, 1723, 1726, 1728, 1729, 1730, 1732, 1735, 1779, 1779, 1782, 1785, 1789, 1794, 1800, 1802, 1804, 1807, 1810, 1813, 1817, 1818, 1824, 1826, 1829, 1830, 1831, 1834, 1839, 1840, 1842, 1845, 1847, 1849, 1851, 1853, 1859, 1863, 1866, 1867, 1870, 1874, 1880, 1888, 0];
let MSG_END: i32[505] = [0, 3, 6, 9, 12, 16, 21, 25, 27, 42, 45, 47, 50, 53, 56, 58, 60, 63, 66, 69, 72, 75, 78, 81, 83, 86, 89, 92, 95, 97, 99, 101, 104, 107, 109, 111, 116, 120, 123, 126, 129, 131, 133, 136, 138, 140, 142, 145, 148, 150, 153, 156, 159, 162, 170, 173, 176, 178, 181, 186, 201, 204, 206, 209, 211, 214, 216, 219, 221, 223, 226, 229, 232, 235, 239, 245, 260, 303, 325, 345, 347, 348, 350, 358, 372, 379, 380, 383, 385, 387, 391, 397, 398, 401, 403, 413, 417, 426, 435, 437, 445, 454, 458, 465, 470, 480, 491, 501, 518, 529, 537, 540, 545, 549, 552, 553, 557, 558, 560, 564, 565, 566, 567, 571, 577, 584, 592, 596, 597, 599, 603, 608, 613, 619, 630, 642, 649, 652, 656, 663, 666, 670, 672, 674, 678, 679, 685, 689, 691, 692, 696, 697, 700, 704, 715, 716, 717, 719, 721, 729, 731, 733, 743, 748, 750, 751, 753, 756, 757, 760, 762, 772, 776, 777, 780, 781, 787, 791, 798, 799, 800, 802, 804, 810, 817, 819, 844, 846, 858, 861, 866, 868, 871, 872, 880, 881, 882, 885, 888, 889, 891, 898, 899, 900, 915, 917, 919, 923, 926, 932, 933, 934, 940, 945, 949, 950, 951, 957, 959, 960, 972, 974, 976, 980, 982, 983, 987, 991, 996, 1002, 1003, 1005, 1006, 1008, 1011, 1015, 1021, 1023, 1025, 1027, 1033, 1038, 1040, 1045, 1047, 1049, 1050, 1055, 1056, 1057, 1057, 1063, 1065, 1067, 1069, 1071, 1073, 1074, 1079, 1081, 1083, 1087, 1090, 1092, 1095, 1098, 1104, 1106, 1112, 1118, 1121, 1123, 1125, 1127, 1132, 1136, 1138, 1140, 1141, 1145, 1148, 1152, 1153, 1157, 1166, 1168, 1169, 1173, 1175, 1177, 1179, 1182, 1184, 1188, 1190, 1193, 1194, 1200, 1202, 1203, 1204, 1207, 1210, 1214, 1221, 1224, 1225, 1238, 1240, 1241, 1242, 1245, 1250, 1254, 1256, 1261, 1267, 1276, 1278, 1284, 1287, 1292, 1302, 1307, 1310, 1313, 1315, 1317, 1325, 1327, 1334, 1337, 1348, 1373, 1377, 1379, 1381, 1383, 1385, 1387, 1389, 1391, 1393, 1396, 1401, 1402, 1404, 1407, 1409, 1412, 1415, 1416, 1420, 1425, 1426, 1427, 1429, 1432, 1434, 1436, 1438, 1440, 1442, 1445, 1447, 1449, 1450, 1453, 1456, 1459, 1460, 1461, 1464, 1466, 1468, 1471, 1473, 1477, 1480, 1482, 1484, 1487, 1489, 1493, 1497, 1499, 1501, 1502, 1503, 1504, 1506, 1508, 1509, 1515, 1516, 1517, 1520, 1523, 1525, 1527, 1530, 1532, 1540, 1542, 1545, 1549, 1551, 1552, 1556, 1561, 1563, 1565, 1566, 1568, 1574, 1575, 1577, 1580, 1585, 1587, 1590, 1595, 1598, 1603, 1604, 1606, 1608, 1610, 1615, 1617, 1621, 1625, 1627, 1629, 1635, 1637, 1639, 1640, 1647, 1648, 1651, 1654, 1657, 1660, 1662, 1664, 1665, 1668, 1670, 1674, 1676, 1679, 1682, 1685, 1687, 1695, 1703, 1714, 1717, 1720, 1723, 1726, 1728, 1729, 1730, 1732, 1735, 1779, 1779, 1782, 1785, 1789, 1794, 1800, 1802, 1804, 1807, 1810, 1813, 1817, 1818, 1824, 1826, 1829, 1830, 1831, 1834, 1839, 1840, 1842, 1845, 1847, 1849, 1851, 1853, 1859, 1863, 1866, 1867, 1870, 1874, 1880, 1888, 1890, 0];
let FIELD_ROWS: FieldRow[1890] = [
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 77, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 78, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 79, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 80, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 81, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 82, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 83, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 84, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "data", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "binaryData", kind: K_MAP_SB, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "immutable", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "data", kind: K_MAP_SB, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "stringData", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "immutable", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "secrets", kind: K_MSG, sub: 85, rep: true, omit: true },
    FieldRow { fnum: 3, name: "imagePullSecrets", kind: K_MSG, sub: 86, rep: true, omit: true },
    FieldRow { fnum: 4, name: "automountServiceAccountToken", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "subsets", kind: K_MSG, sub: 87, rep: true, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: false },
    FieldRow { fnum: 2, name: "involvedObject", kind: K_MSG, sub: 85, rep: false, omit: false },
    FieldRow { fnum: 3, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "source", kind: K_MSG, sub: 88, rep: false, omit: true },
    FieldRow { fnum: 6, name: "firstTimestamp", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "lastTimestamp", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "count", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 9, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 10, name: "eventTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 11, name: "series", kind: K_MSG, sub: 89, rep: false, omit: false },
    FieldRow { fnum: 12, name: "action", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 13, name: "related", kind: K_MSG, sub: 85, rep: false, omit: false },
    FieldRow { fnum: 14, name: "reportingComponent", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 15, name: "reportingInstance", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 90, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 91, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 92, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 93, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 94, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 95, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 96, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 97, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 98, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "template", kind: K_MSG, sub: 99, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "target", kind: K_MSG, sub: 85, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 100, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 101, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 102, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 103, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 104, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 105, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 106, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 107, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "data", kind: K_RAW_EXT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "revision", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 108, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 109, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 110, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 111, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "rules", kind: K_MSG, sub: 112, rep: true, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "subjects", kind: K_MSG, sub: 113, rep: true, omit: true },
    FieldRow { fnum: 3, name: "roleRef", kind: K_MSG, sub: 114, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "rules", kind: K_MSG, sub: 112, rep: true, omit: false },
    FieldRow { fnum: 3, name: "aggregationRule", kind: K_MSG, sub: 115, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "subjects", kind: K_MSG, sub: 113, rep: true, omit: true },
    FieldRow { fnum: 3, name: "roleRef", kind: K_MSG, sub: 114, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 116, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 117, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 118, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 119, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 120, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 121, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 122, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 123, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 124, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "deleteOptions", kind: K_MSG, sub: 75, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 125, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "value", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "globalDefault", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "description", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "preemptionPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "endpoints", kind: K_MSG, sub: 126, rep: true, omit: false },
    FieldRow { fnum: 3, name: "ports", kind: K_MSG, sub: 127, rep: true, omit: false },
    FieldRow { fnum: 4, name: "addressType", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 128, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 129, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 130, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 131, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 132, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 133, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "webhooks", kind: K_MSG, sub: 134, rep: true, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "webhooks", kind: K_MSG, sub: 135, rep: true, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 136, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 137, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 138, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 139, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 140, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 141, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 142, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 143, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 144, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "status", kind: K_MSG, sub: 145, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 146, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 147, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 148, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 147, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 149, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 150, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 146, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 147, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "provisioner", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "parameters", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reclaimPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "mountOptions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 6, name: "allowVolumeExpansion", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "volumeBindingMode", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "allowedTopologies", kind: K_MSG, sub: 151, rep: true, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 152, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 153, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "driverName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "parameters", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 154, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 155, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 156, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "nodeTopology", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 3, name: "storageClassName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "capacity", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "maximumVolumeSize", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: false },
    FieldRow { fnum: 2, name: "eventTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "series", kind: K_MSG, sub: 158, rep: false, omit: false },
    FieldRow { fnum: 4, name: "reportingController", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "reportingInstance", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "action", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "regarding", kind: K_MSG, sub: 85, rep: false, omit: true },
    FieldRow { fnum: 9, name: "related", kind: K_MSG, sub: 85, rep: false, omit: false },
    FieldRow { fnum: 10, name: "note", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 11, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 12, name: "deprecatedSource", kind: K_MSG, sub: 88, rep: false, omit: true },
    FieldRow { fnum: 13, name: "deprecatedFirstTimestamp", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 14, name: "deprecatedLastTimestamp", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 15, name: "deprecatedCount", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 159, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 160, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 161, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 162, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 163, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 164, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 165, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 166, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 167, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 168, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 169, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 170, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 171, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 172, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 173, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 174, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 175, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 176, rep: false, omit: false },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 177, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 178, rep: false, omit: true },
    FieldRow { fnum: 3, name: "status", kind: K_MSG, sub: 179, rep: false, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "handler", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "overhead", kind: K_MSG, sub: 180, rep: false, omit: false },
    FieldRow { fnum: 4, name: "scheduling", kind: K_MSG, sub: 181, rep: false, omit: false },
    FieldRow { fnum: 1, name: "gracePeriodSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "preconditions", kind: K_MSG, sub: 182, rep: false, omit: false },
    FieldRow { fnum: 3, name: "orphanDependents", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "propagationPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "dryRun", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 6, name: "ignoreStoreReadErrorWithClusterBreakingPotential", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "generateName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "selfLink", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "uid", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "resourceVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "generation", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "creationTimestamp", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 9, name: "deletionTimestamp", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "deletionGracePeriodSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 11, name: "labels", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 12, name: "annotations", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 13, name: "ownerReferences", kind: K_MSG, sub: 183, rep: true, omit: true },
    FieldRow { fnum: 14, name: "finalizers", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 17, name: "managedFields", kind: K_MSG, sub: 184, rep: true, omit: true },
    FieldRow { fnum: 1, name: "volumes", kind: K_MSG, sub: 185, rep: true, omit: true },
    FieldRow { fnum: 2, name: "containers", kind: K_MSG, sub: 186, rep: true, omit: false },
    FieldRow { fnum: 3, name: "restartPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "terminationGracePeriodSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "activeDeadlineSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "dnsPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "nodeSelector", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "serviceAccountName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 9, name: "serviceAccount", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 10, name: "nodeName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 11, name: "hostNetwork", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 12, name: "hostPID", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 13, name: "hostIPC", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 14, name: "securityContext", kind: K_MSG, sub: 188, rep: false, omit: false },
    FieldRow { fnum: 15, name: "imagePullSecrets", kind: K_MSG, sub: 86, rep: true, omit: true },
    FieldRow { fnum: 16, name: "hostname", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 17, name: "subdomain", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 18, name: "affinity", kind: K_MSG, sub: 189, rep: false, omit: false },
    FieldRow { fnum: 19, name: "schedulerName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 20, name: "initContainers", kind: K_MSG, sub: 186, rep: true, omit: true },
    FieldRow { fnum: 21, name: "automountServiceAccountToken", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 22, name: "tolerations", kind: K_MSG, sub: 190, rep: true, omit: true },
    FieldRow { fnum: 23, name: "hostAliases", kind: K_MSG, sub: 191, rep: true, omit: true },
    FieldRow { fnum: 24, name: "priorityClassName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 25, name: "priority", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 26, name: "dnsConfig", kind: K_MSG, sub: 192, rep: false, omit: false },
    FieldRow { fnum: 27, name: "shareProcessNamespace", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 28, name: "readinessGates", kind: K_MSG, sub: 193, rep: true, omit: true },
    FieldRow { fnum: 29, name: "runtimeClassName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 30, name: "enableServiceLinks", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 31, name: "preemptionPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 32, name: "overhead", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 33, name: "topologySpreadConstraints", kind: K_MSG, sub: 194, rep: true, omit: true },
    FieldRow { fnum: 34, name: "ephemeralContainers", kind: K_MSG, sub: 187, rep: true, omit: true },
    FieldRow { fnum: 35, name: "setHostnameAsFQDN", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 36, name: "os", kind: K_MSG, sub: 195, rep: false, omit: false },
    FieldRow { fnum: 37, name: "hostUsers", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 38, name: "schedulingGates", kind: K_MSG, sub: 196, rep: true, omit: true },
    FieldRow { fnum: 39, name: "resourceClaims", kind: K_MSG, sub: 197, rep: true, omit: true },
    FieldRow { fnum: 40, name: "resources", kind: K_MSG, sub: 198, rep: false, omit: false },
    FieldRow { fnum: 41, name: "hostnameOverride", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 43, name: "schedulingGroup", kind: K_MSG, sub: 199, rep: false, omit: false },
    FieldRow { fnum: 44, name: "evictionResponders", kind: K_MSG, sub: 200, rep: true, omit: true },
    FieldRow { fnum: 1, name: "phase", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "conditions", kind: K_MSG, sub: 201, rep: true, omit: true },
    FieldRow { fnum: 3, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "hostIP", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "podIP", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "startTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "containerStatuses", kind: K_MSG, sub: 204, rep: true, omit: true },
    FieldRow { fnum: 9, name: "qosClass", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 10, name: "initContainerStatuses", kind: K_MSG, sub: 204, rep: true, omit: true },
    FieldRow { fnum: 11, name: "nominatedNodeName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 12, name: "podIPs", kind: K_MSG, sub: 203, rep: true, omit: true },
    FieldRow { fnum: 13, name: "ephemeralContainerStatuses", kind: K_MSG, sub: 204, rep: true, omit: true },
    FieldRow { fnum: 14, name: "resize", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 15, name: "resourceClaimStatuses", kind: K_MSG, sub: 205, rep: true, omit: true },
    FieldRow { fnum: 16, name: "hostIPs", kind: K_MSG, sub: 202, rep: true, omit: true },
    FieldRow { fnum: 17, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 18, name: "extendedResourceClaimStatus", kind: K_MSG, sub: 206, rep: false, omit: false },
    FieldRow { fnum: 19, name: "allocatedResources", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 20, name: "resources", kind: K_MSG, sub: 198, rep: false, omit: false },
    FieldRow { fnum: 21, name: "nodeAllocatableResourceClaimStatuses", kind: K_MSG, sub: 207, rep: true, omit: true },
    FieldRow { fnum: 22, name: "volumeHealth", kind: K_MSG, sub: 208, rep: true, omit: true },
    FieldRow { fnum: 1, name: "ports", kind: K_MSG, sub: 209, rep: true, omit: true },
    FieldRow { fnum: 2, name: "selector", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "clusterIP", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "externalIPs", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 7, name: "sessionAffinity", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "loadBalancerIP", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 9, name: "loadBalancerSourceRanges", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 10, name: "externalName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 11, name: "externalTrafficPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 12, name: "healthCheckNodePort", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 13, name: "publishNotReadyAddresses", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 14, name: "sessionAffinityConfig", kind: K_MSG, sub: 210, rep: false, omit: false },
    FieldRow { fnum: 17, name: "ipFamilyPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 18, name: "clusterIPs", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 19, name: "ipFamilies", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 20, name: "allocateLoadBalancerNodePorts", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 21, name: "loadBalancerClass", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 22, name: "internalTrafficPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 23, name: "trafficDistribution", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "loadBalancer", kind: K_MSG, sub: 211, rep: false, omit: true },
    FieldRow { fnum: 2, name: "conditions", kind: K_MSG, sub: 212, rep: true, omit: true },
    FieldRow { fnum: 1, name: "finalizers", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "phase", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "conditions", kind: K_MSG, sub: 213, rep: true, omit: true },
    FieldRow { fnum: 1, name: "podCIDR", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "externalID", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "providerID", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "unschedulable", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "taints", kind: K_MSG, sub: 214, rep: true, omit: true },
    FieldRow { fnum: 6, name: "configSource", kind: K_MSG, sub: 215, rep: false, omit: false },
    FieldRow { fnum: 7, name: "podCIDRs", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 8, name: "podPreemptionPolicy", kind: K_MSG, sub: 216, rep: false, omit: false },
    FieldRow { fnum: 1, name: "capacity", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "allocatable", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "phase", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "conditions", kind: K_MSG, sub: 217, rep: true, omit: true },
    FieldRow { fnum: 5, name: "addresses", kind: K_MSG, sub: 218, rep: true, omit: true },
    FieldRow { fnum: 6, name: "daemonEndpoints", kind: K_MSG, sub: 219, rep: false, omit: true },
    FieldRow { fnum: 7, name: "nodeInfo", kind: K_MSG, sub: 220, rep: false, omit: true },
    FieldRow { fnum: 8, name: "images", kind: K_MSG, sub: 221, rep: true, omit: true },
    FieldRow { fnum: 9, name: "volumesInUse", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 10, name: "volumesAttached", kind: K_MSG, sub: 222, rep: true, omit: true },
    FieldRow { fnum: 11, name: "config", kind: K_MSG, sub: 223, rep: false, omit: false },
    FieldRow { fnum: 12, name: "runtimeHandlers", kind: K_MSG, sub: 224, rep: true, omit: true },
    FieldRow { fnum: 13, name: "features", kind: K_MSG, sub: 225, rep: false, omit: false },
    FieldRow { fnum: 14, name: "declaredFeatures", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "kind", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "uid", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "apiVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "resourceVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "fieldPath", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "addresses", kind: K_MSG, sub: 226, rep: true, omit: true },
    FieldRow { fnum: 2, name: "notReadyAddresses", kind: K_MSG, sub: 226, rep: true, omit: true },
    FieldRow { fnum: 3, name: "ports", kind: K_MSG, sub: 227, rep: true, omit: true },
    FieldRow { fnum: 1, name: "component", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "host", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "count", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "lastObservedTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "selector", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "template", kind: K_MSG, sub: 99, rep: false, omit: false },
    FieldRow { fnum: 4, name: "minReadySeconds", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "fullyLabeledReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "readyReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "availableReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "conditions", kind: K_MSG, sub: 228, rep: true, omit: true },
    FieldRow { fnum: 1, name: "limits", kind: K_MSG, sub: 229, rep: true, omit: false },
    FieldRow { fnum: 1, name: "hard", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "scopes", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 3, name: "scopeSelector", kind: K_MSG, sub: 230, rep: false, omit: false },
    FieldRow { fnum: 1, name: "hard", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "used", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "capacity", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "persistentVolumeSource", kind: K_INLINE, sub: 231, rep: false, omit: false },
    FieldRow { fnum: 3, name: "accessModes", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "claimRef", kind: K_MSG, sub: 85, rep: false, omit: false },
    FieldRow { fnum: 5, name: "persistentVolumeReclaimPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "storageClassName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "mountOptions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 8, name: "volumeMode", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 9, name: "nodeAffinity", kind: K_MSG, sub: 232, rep: false, omit: false },
    FieldRow { fnum: 10, name: "volumeAttributesClassName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "phase", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "lastPhaseTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "accessModes", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "resources", kind: K_MSG, sub: 233, rep: false, omit: true },
    FieldRow { fnum: 3, name: "volumeName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "selector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 5, name: "storageClassName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "volumeMode", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "dataSource", kind: K_MSG, sub: 234, rep: false, omit: false },
    FieldRow { fnum: 8, name: "dataSourceRef", kind: K_MSG, sub: 235, rep: false, omit: false },
    FieldRow { fnum: 9, name: "volumeAttributesClassName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "phase", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "accessModes", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 3, name: "capacity", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "conditions", kind: K_MSG, sub: 236, rep: true, omit: true },
    FieldRow { fnum: 5, name: "allocatedResources", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "allocatedResourceStatuses", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "currentVolumeAttributesClassName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 9, name: "modifyVolumeStatus", kind: K_MSG, sub: 237, rep: false, omit: false },
    FieldRow { fnum: 10, name: "healthStatus", kind: K_MSG, sub: 238, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 77, rep: false, omit: true },
    FieldRow { fnum: 1, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "selector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 3, name: "template", kind: K_MSG, sub: 99, rep: false, omit: false },
    FieldRow { fnum: 4, name: "strategy", kind: K_MSG, sub: 239, rep: false, omit: true },
    FieldRow { fnum: 5, name: "minReadySeconds", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "revisionHistoryLimit", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "paused", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 9, name: "progressDeadlineSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "updatedReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "availableReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "unavailableReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "conditions", kind: K_MSG, sub: 240, rep: true, omit: true },
    FieldRow { fnum: 7, name: "readyReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "collisionCount", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 9, name: "terminatingReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "selector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 3, name: "template", kind: K_MSG, sub: 99, rep: false, omit: true },
    FieldRow { fnum: 4, name: "minReadySeconds", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "fullyLabeledReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "readyReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "availableReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "conditions", kind: K_MSG, sub: 241, rep: true, omit: true },
    FieldRow { fnum: 7, name: "terminatingReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "selector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 2, name: "template", kind: K_MSG, sub: 99, rep: false, omit: false },
    FieldRow { fnum: 3, name: "updateStrategy", kind: K_MSG, sub: 242, rep: false, omit: true },
    FieldRow { fnum: 4, name: "minReadySeconds", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "revisionHistoryLimit", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "currentNumberScheduled", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "numberMisscheduled", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "desiredNumberScheduled", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "numberReady", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "updatedNumberScheduled", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "numberAvailable", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "numberUnavailable", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 9, name: "collisionCount", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "conditions", kind: K_MSG, sub: 243, rep: true, omit: true },
    FieldRow { fnum: 1, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "selector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 3, name: "template", kind: K_MSG, sub: 99, rep: false, omit: false },
    FieldRow { fnum: 4, name: "volumeClaimTemplates", kind: K_MSG, sub: 14, rep: true, omit: true },
    FieldRow { fnum: 5, name: "serviceName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "podManagementPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "updateStrategy", kind: K_MSG, sub: 244, rep: false, omit: true },
    FieldRow { fnum: 8, name: "revisionHistoryLimit", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 9, name: "minReadySeconds", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 10, name: "persistentVolumeClaimRetentionPolicy", kind: K_MSG, sub: 245, rep: false, omit: false },
    FieldRow { fnum: 11, name: "ordinals", kind: K_MSG, sub: 246, rep: false, omit: false },
    FieldRow { fnum: 1, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "readyReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "currentReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "updatedReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "currentRevision", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "updateRevision", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 9, name: "collisionCount", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "conditions", kind: K_MSG, sub: 247, rep: true, omit: true },
    FieldRow { fnum: 11, name: "availableReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "parallelism", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "completions", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "activeDeadlineSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "selector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 5, name: "manualSelector", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "template", kind: K_MSG, sub: 99, rep: false, omit: false },
    FieldRow { fnum: 7, name: "backoffLimit", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "ttlSecondsAfterFinished", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 9, name: "completionMode", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "suspend", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 11, name: "podFailurePolicy", kind: K_MSG, sub: 248, rep: false, omit: false },
    FieldRow { fnum: 12, name: "backoffLimitPerIndex", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 13, name: "maxFailedIndexes", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 14, name: "podReplacementPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 15, name: "managedBy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 16, name: "successPolicy", kind: K_MSG, sub: 249, rep: false, omit: false },
    FieldRow { fnum: 17, name: "scheduling", kind: K_MSG, sub: 250, rep: false, omit: false },
    FieldRow { fnum: 1, name: "conditions", kind: K_MSG, sub: 251, rep: true, omit: true },
    FieldRow { fnum: 2, name: "startTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "completionTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "active", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "succeeded", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "failed", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "completedIndexes", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "uncountedTerminatedPods", kind: K_MSG, sub: 252, rep: false, omit: false },
    FieldRow { fnum: 9, name: "ready", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "failedIndexes", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 11, name: "terminating", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "schedule", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "startingDeadlineSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "concurrencyPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "suspend", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "jobTemplate", kind: K_MSG, sub: 253, rep: false, omit: false },
    FieldRow { fnum: 6, name: "successfulJobsHistoryLimit", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "failedJobsHistoryLimit", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "timeZone", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "active", kind: K_MSG, sub: 85, rep: true, omit: true },
    FieldRow { fnum: 4, name: "lastScheduleTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "lastSuccessfulTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "verbs", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 2, name: "apiGroups", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 3, name: "resources", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "resourceNames", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 5, name: "nonResourceURLs", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "apiGroup", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "apiGroup", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "clusterRoleSelectors", kind: K_MSG, sub: 157, rep: true, omit: true },
    FieldRow { fnum: 1, name: "defaultBackend", kind: K_MSG, sub: 254, rep: false, omit: false },
    FieldRow { fnum: 2, name: "tls", kind: K_MSG, sub: 255, rep: true, omit: true },
    FieldRow { fnum: 3, name: "rules", kind: K_MSG, sub: 256, rep: true, omit: true },
    FieldRow { fnum: 4, name: "ingressClassName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "loadBalancer", kind: K_MSG, sub: 257, rep: false, omit: true },
    FieldRow { fnum: 1, name: "controller", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "parameters", kind: K_MSG, sub: 258, rep: false, omit: false },
    FieldRow { fnum: 1, name: "podSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 2, name: "ingress", kind: K_MSG, sub: 259, rep: true, omit: true },
    FieldRow { fnum: 3, name: "egress", kind: K_MSG, sub: 260, rep: true, omit: true },
    FieldRow { fnum: 4, name: "policyTypes", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "parentRef", kind: K_MSG, sub: 261, rep: false, omit: false },
    FieldRow { fnum: 1, name: "cidrs", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "conditions", kind: K_MSG, sub: 212, rep: true, omit: true },
    FieldRow { fnum: 1, name: "minAvailable", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "selector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 3, name: "maxUnavailable", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "unhealthyPodEvictionPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "disruptionsAllowed", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "currentHealthy", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "desiredHealthy", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "expectedPods", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "conditions", kind: K_MSG, sub: 212, rep: true, omit: true },
    FieldRow { fnum: 1, name: "holderIdentity", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "leaseDurationSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "acquireTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "renewTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "leaseTransitions", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "strategy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "preferredHolder", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "addresses", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 2, name: "conditions", kind: K_MSG, sub: 262, rep: false, omit: true },
    FieldRow { fnum: 3, name: "hostname", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "targetRef", kind: K_MSG, sub: 85, rep: false, omit: false },
    FieldRow { fnum: 5, name: "deprecatedTopology", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "nodeName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "zone", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "hints", kind: K_MSG, sub: 263, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "protocol", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "appProtocol", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "replicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "selector", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "scaleTargetRef", kind: K_MSG, sub: 264, rep: false, omit: false },
    FieldRow { fnum: 2, name: "minReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "maxReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "targetCPUUtilizationPercentage", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "lastScaleTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "currentReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "desiredReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "currentCPUUtilizationPercentage", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "scaleTargetRef", kind: K_MSG, sub: 265, rep: false, omit: false },
    FieldRow { fnum: 2, name: "minReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "maxReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "metrics", kind: K_MSG, sub: 266, rep: true, omit: true },
    FieldRow { fnum: 5, name: "behavior", kind: K_MSG, sub: 267, rep: false, omit: false },
    FieldRow { fnum: 1, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "lastScaleTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "currentReplicas", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "desiredReplicas", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "currentMetrics", kind: K_MSG, sub: 268, rep: true, omit: false },
    FieldRow { fnum: 6, name: "conditions", kind: K_MSG, sub: 269, rep: true, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "clientConfig", kind: K_MSG, sub: 270, rep: false, omit: false },
    FieldRow { fnum: 3, name: "rules", kind: K_MSG, sub: 271, rep: true, omit: true },
    FieldRow { fnum: 4, name: "failurePolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "namespaceSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 6, name: "sideEffects", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "timeoutSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "admissionReviewVersions", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 9, name: "matchPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "objectSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 11, name: "matchConditions", kind: K_MSG, sub: 272, rep: true, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "clientConfig", kind: K_MSG, sub: 270, rep: false, omit: false },
    FieldRow { fnum: 3, name: "rules", kind: K_MSG, sub: 271, rep: true, omit: true },
    FieldRow { fnum: 4, name: "failurePolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "namespaceSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 6, name: "sideEffects", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "timeoutSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "admissionReviewVersions", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 9, name: "matchPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "reinvocationPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 11, name: "objectSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 12, name: "matchConditions", kind: K_MSG, sub: 272, rep: true, omit: true },
    FieldRow { fnum: 1, name: "paramKind", kind: K_MSG, sub: 273, rep: false, omit: false },
    FieldRow { fnum: 2, name: "matchConstraints", kind: K_MSG, sub: 274, rep: false, omit: false },
    FieldRow { fnum: 3, name: "validations", kind: K_MSG, sub: 275, rep: true, omit: true },
    FieldRow { fnum: 4, name: "failurePolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "auditAnnotations", kind: K_MSG, sub: 276, rep: true, omit: true },
    FieldRow { fnum: 6, name: "matchConditions", kind: K_MSG, sub: 272, rep: true, omit: true },
    FieldRow { fnum: 7, name: "variables", kind: K_MSG, sub: 277, rep: true, omit: true },
    FieldRow { fnum: 1, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "typeChecking", kind: K_MSG, sub: 278, rep: false, omit: false },
    FieldRow { fnum: 3, name: "conditions", kind: K_MSG, sub: 212, rep: true, omit: true },
    FieldRow { fnum: 1, name: "policyName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "paramRef", kind: K_MSG, sub: 279, rep: false, omit: false },
    FieldRow { fnum: 3, name: "matchResources", kind: K_MSG, sub: 274, rep: false, omit: false },
    FieldRow { fnum: 4, name: "validationActions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "paramKind", kind: K_MSG, sub: 273, rep: false, omit: false },
    FieldRow { fnum: 2, name: "matchConstraints", kind: K_MSG, sub: 274, rep: false, omit: false },
    FieldRow { fnum: 3, name: "variables", kind: K_MSG, sub: 277, rep: true, omit: true },
    FieldRow { fnum: 4, name: "mutations", kind: K_MSG, sub: 280, rep: true, omit: true },
    FieldRow { fnum: 5, name: "failurePolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "matchConditions", kind: K_MSG, sub: 272, rep: true, omit: true },
    FieldRow { fnum: 7, name: "reinvocationPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "policyName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "paramRef", kind: K_MSG, sub: 279, rep: false, omit: false },
    FieldRow { fnum: 3, name: "matchResources", kind: K_MSG, sub: 274, rep: false, omit: false },
    FieldRow { fnum: 1, name: "audiences", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 3, name: "boundObjectRef", kind: K_MSG, sub: 281, rep: false, omit: false },
    FieldRow { fnum: 4, name: "expirationSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "attestations", kind: K_MAP_SM, sub: 282, rep: false, omit: true },
    FieldRow { fnum: 1, name: "token", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "expirationTimestamp", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "token", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "audiences", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "authenticated", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "user", kind: K_MSG, sub: 283, rep: false, omit: true },
    FieldRow { fnum: 3, name: "error", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "audiences", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "userInfo", kind: K_MSG, sub: 283, rep: false, omit: true },
    FieldRow { fnum: 1, name: "resourceAttributes", kind: K_MSG, sub: 284, rep: false, omit: false },
    FieldRow { fnum: 2, name: "nonResourceAttributes", kind: K_MSG, sub: 285, rep: false, omit: false },
    FieldRow { fnum: 3, name: "user", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "groups", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 5, name: "extra", kind: K_MAP_SM, sub: 286, rep: false, omit: true },
    FieldRow { fnum: 6, name: "uid", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "allowed", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "evaluationError", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "denied", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "resourceAttributes", kind: K_MSG, sub: 284, rep: false, omit: false },
    FieldRow { fnum: 2, name: "nonResourceAttributes", kind: K_MSG, sub: 285, rep: false, omit: false },
    FieldRow { fnum: 1, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "resourceRules", kind: K_MSG, sub: 287, rep: true, omit: false },
    FieldRow { fnum: 2, name: "nonResourceRules", kind: K_MSG, sub: 288, rep: true, omit: false },
    FieldRow { fnum: 3, name: "incomplete", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "evaluationError", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "matchLabelExpressions", kind: K_MSG, sub: 289, rep: true, omit: true },
    FieldRow { fnum: 1, name: "attacher", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "source", kind: K_MSG, sub: 290, rep: false, omit: false },
    FieldRow { fnum: 3, name: "nodeName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "attached", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "attachmentMetadata", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "attachError", kind: K_MSG, sub: 291, rep: false, omit: false },
    FieldRow { fnum: 4, name: "detachError", kind: K_MSG, sub: 291, rep: false, omit: false },
    FieldRow { fnum: 1, name: "attachRequired", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "podInfoOnMount", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "volumeLifecycleModes", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "storageCapacity", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "fsGroupPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "tokenRequests", kind: K_MSG, sub: 292, rep: true, omit: true },
    FieldRow { fnum: 7, name: "requiresRepublish", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "seLinuxMount", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 9, name: "nodeAllocatableUpdatePeriodSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "serviceAccountTokenInSecrets", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 11, name: "preventPodSchedulingIfMissing", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "drivers", kind: K_MSG, sub: 293, rep: true, omit: false },
    FieldRow { fnum: 1, name: "storageHealth", kind: K_MSG, sub: 294, rep: true, omit: true },
    FieldRow { fnum: 1, name: "matchLabels", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "matchExpressions", kind: K_MSG, sub: 295, rep: true, omit: true },
    FieldRow { fnum: 1, name: "count", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "lastObservedTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "request", kind: K_BYTES, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "username", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "uid", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "groups", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 5, name: "usages", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 6, name: "extra", kind: K_MAP_SM, sub: 296, rep: false, omit: true },
    FieldRow { fnum: 7, name: "signerName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "expirationSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "conditions", kind: K_MSG, sub: 297, rep: true, omit: true },
    FieldRow { fnum: 2, name: "certificate", kind: K_BYTES, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "signerName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "trustBundle", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "signerName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "podName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "podUID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "serviceAccountName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "serviceAccountUID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "nodeName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "nodeUID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "maxExpirationSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 11, name: "unverifiedUserAnnotations", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 12, name: "stubPKCS10Request", kind: K_BYTES, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "conditions", kind: K_MSG, sub: 212, rep: true, omit: true },
    FieldRow { fnum: 2, name: "certificateChain", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "notBefore", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "beginRefreshAt", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "notAfter", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "signerName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "trustBundle", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "resource", kind: K_MSG, sub: 298, rep: false, omit: false },
    FieldRow { fnum: 1, name: "conditions", kind: K_MSG, sub: 212, rep: true, omit: true },
    FieldRow { fnum: 2, name: "resourceVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "selectors", kind: K_MSG, sub: 299, rep: true, omit: true },
    FieldRow { fnum: 2, name: "config", kind: K_MSG, sub: 300, rep: true, omit: true },
    FieldRow { fnum: 4, name: "extendedResourceName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "devices", kind: K_MSG, sub: 301, rep: false, omit: false },
    FieldRow { fnum: 1, name: "allocation", kind: K_MSG, sub: 302, rep: false, omit: false },
    FieldRow { fnum: 2, name: "reservedFor", kind: K_MSG, sub: 303, rep: true, omit: true },
    FieldRow { fnum: 4, name: "devices", kind: K_MSG, sub: 304, rep: true, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 168, rep: false, omit: false },
    FieldRow { fnum: 1, name: "driver", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "pool", kind: K_MSG, sub: 305, rep: false, omit: false },
    FieldRow { fnum: 3, name: "nodeName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "nodeSelector", kind: K_MSG, sub: 306, rep: false, omit: false },
    FieldRow { fnum: 5, name: "allNodes", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "devices", kind: K_MSG, sub: 307, rep: true, omit: true },
    FieldRow { fnum: 7, name: "perDeviceNodeSelection", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "sharedCounters", kind: K_MSG, sub: 308, rep: true, omit: true },
    FieldRow { fnum: 9, name: "partitionTypeAttribute", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "skipNodeOperations", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "priorityLevelConfiguration", kind: K_MSG, sub: 309, rep: false, omit: false },
    FieldRow { fnum: 2, name: "matchingPrecedence", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "distinguisherMethod", kind: K_MSG, sub: 310, rep: false, omit: false },
    FieldRow { fnum: 4, name: "rules", kind: K_MSG, sub: 311, rep: true, omit: true },
    FieldRow { fnum: 1, name: "conditions", kind: K_MSG, sub: 312, rep: true, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "limited", kind: K_MSG, sub: 313, rep: false, omit: false },
    FieldRow { fnum: 3, name: "exempt", kind: K_MSG, sub: 314, rep: false, omit: false },
    FieldRow { fnum: 1, name: "conditions", kind: K_MSG, sub: 315, rep: true, omit: true },
    FieldRow { fnum: 1, name: "group", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "names", kind: K_MSG, sub: 316, rep: false, omit: false },
    FieldRow { fnum: 4, name: "scope", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "versions", kind: K_MSG, sub: 317, rep: true, omit: false },
    FieldRow { fnum: 9, name: "conversion", kind: K_MSG, sub: 318, rep: false, omit: false },
    FieldRow { fnum: 10, name: "preserveUnknownFields", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "conditions", kind: K_MSG, sub: 319, rep: true, omit: false },
    FieldRow { fnum: 2, name: "acceptedNames", kind: K_MSG, sub: 316, rep: false, omit: false },
    FieldRow { fnum: 3, name: "storedVersions", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 4, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "service", kind: K_MSG, sub: 320, rep: false, omit: false },
    FieldRow { fnum: 2, name: "group", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "version", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "insecureSkipTLSVerify", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "caBundle", kind: K_BYTES, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "groupPriorityMinimum", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "versionPriority", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "conditions", kind: K_MSG, sub: 321, rep: true, omit: true },
    FieldRow { fnum: 1, name: "podFixed", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "nodeSelector", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "tolerations", kind: K_MSG, sub: 190, rep: true, omit: true },
    FieldRow { fnum: 1, name: "uid", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "resourceVersion", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "uid", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "apiVersion", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "controller", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "blockOwnerDeletion", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "manager", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "operation", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "apiVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "time", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "fieldsType", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "fieldsV1", kind: K_RAW_EXT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "subresource", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "volumeSource", kind: K_INLINE, sub: 322, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "image", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "command", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "args", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 5, name: "workingDir", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "ports", kind: K_MSG, sub: 323, rep: true, omit: true },
    FieldRow { fnum: 7, name: "env", kind: K_MSG, sub: 325, rep: true, omit: true },
    FieldRow { fnum: 8, name: "resources", kind: K_MSG, sub: 198, rep: false, omit: true },
    FieldRow { fnum: 9, name: "volumeMounts", kind: K_MSG, sub: 328, rep: true, omit: true },
    FieldRow { fnum: 10, name: "livenessProbe", kind: K_MSG, sub: 330, rep: false, omit: false },
    FieldRow { fnum: 11, name: "readinessProbe", kind: K_MSG, sub: 330, rep: false, omit: false },
    FieldRow { fnum: 12, name: "lifecycle", kind: K_MSG, sub: 331, rep: false, omit: false },
    FieldRow { fnum: 13, name: "terminationMessagePath", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 14, name: "imagePullPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 15, name: "securityContext", kind: K_MSG, sub: 332, rep: false, omit: false },
    FieldRow { fnum: 16, name: "stdin", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 17, name: "stdinOnce", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 18, name: "tty", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 19, name: "envFrom", kind: K_MSG, sub: 324, rep: true, omit: true },
    FieldRow { fnum: 20, name: "terminationMessagePolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 21, name: "volumeDevices", kind: K_MSG, sub: 329, rep: true, omit: true },
    FieldRow { fnum: 22, name: "startupProbe", kind: K_MSG, sub: 330, rep: false, omit: false },
    FieldRow { fnum: 23, name: "resizePolicy", kind: K_MSG, sub: 326, rep: true, omit: true },
    FieldRow { fnum: 24, name: "restartPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 25, name: "restartPolicyRules", kind: K_MSG, sub: 327, rep: true, omit: true },
    FieldRow { fnum: 1, name: "ephemeralContainerCommon", kind: K_INLINE, sub: 333, rep: false, omit: false },
    FieldRow { fnum: 2, name: "targetContainerName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "seLinuxOptions", kind: K_MSG, sub: 334, rep: false, omit: false },
    FieldRow { fnum: 2, name: "runAsUser", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "runAsNonRoot", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "supplementalGroups", kind: K_INT, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 5, name: "fsGroup", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "runAsGroup", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "sysctls", kind: K_MSG, sub: 335, rep: true, omit: true },
    FieldRow { fnum: 9, name: "fsGroupChangePolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "seccompProfile", kind: K_MSG, sub: 336, rep: false, omit: false },
    FieldRow { fnum: 11, name: "appArmorProfile", kind: K_MSG, sub: 337, rep: false, omit: false },
    FieldRow { fnum: 12, name: "supplementalGroupsPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 13, name: "seLinuxChangePolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "nodeAffinity", kind: K_MSG, sub: 338, rep: false, omit: false },
    FieldRow { fnum: 2, name: "podAffinity", kind: K_MSG, sub: 339, rep: false, omit: false },
    FieldRow { fnum: 3, name: "podAntiAffinity", kind: K_MSG, sub: 340, rep: false, omit: false },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "operator", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "value", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "effect", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "tolerationSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "ip", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "hostnames", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "nameservers", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "searches", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 3, name: "options", kind: K_MSG, sub: 341, rep: true, omit: true },
    FieldRow { fnum: 1, name: "conditionType", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "maxSkew", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "topologyKey", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "whenUnsatisfiable", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "labelSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 5, name: "minDomains", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "nodeAffinityPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "nodeTaintsPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "matchLabelKeys", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "resourceClaimName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "resourceClaimTemplateName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "limits", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "requests", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "claims", kind: K_MSG, sub: 342, rep: true, omit: true },
    FieldRow { fnum: 1, name: "podGroupName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "priority", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastProbeTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "ip", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "ip", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "state", kind: K_MSG, sub: 343, rep: false, omit: true },
    FieldRow { fnum: 3, name: "lastState", kind: K_MSG, sub: 343, rep: false, omit: true },
    FieldRow { fnum: 4, name: "ready", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "restartCount", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "image", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "imageID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "containerID", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 9, name: "started", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "allocatedResources", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 11, name: "resources", kind: K_MSG, sub: 198, rep: false, omit: false },
    FieldRow { fnum: 12, name: "volumeMounts", kind: K_MSG, sub: 344, rep: true, omit: true },
    FieldRow { fnum: 13, name: "user", kind: K_MSG, sub: 345, rep: false, omit: false },
    FieldRow { fnum: 14, name: "allocatedResourcesStatus", kind: K_MSG, sub: 346, rep: true, omit: true },
    FieldRow { fnum: 15, name: "stopSignal", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "resourceClaimName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "requestMappings", kind: K_MSG, sub: 347, rep: true, omit: false },
    FieldRow { fnum: 2, name: "resourceClaimName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "resourceClaimName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "containers", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "mapping", kind: K_MSG, sub: 348, rep: true, omit: true },
    FieldRow { fnum: 5, name: "overhead", kind: K_MSG, sub: 349, rep: true, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "healthConditions", kind: K_MSG, sub: 350, rep: true, omit: true },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "protocol", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "targetPort", kind: K_INTSTR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "nodePort", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "appProtocol", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "clientIP", kind: K_MSG, sub: 351, rep: false, omit: false },
    FieldRow { fnum: 1, name: "ingress", kind: K_MSG, sub: 352, rep: true, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "reason", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "message", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "value", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "effect", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "timeAdded", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "configMap", kind: K_MSG, sub: 353, rep: false, omit: false },
    FieldRow { fnum: 1, name: "disableResizePreemption", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastHeartbeatTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "address", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "kubeletEndpoint", kind: K_MSG, sub: 354, rep: false, omit: true },
    FieldRow { fnum: 1, name: "machineID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "systemUUID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "bootID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "kernelVersion", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "osImage", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "containerRuntimeVersion", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "kubeletVersion", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "kubeProxyVersion", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 9, name: "operatingSystem", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "architecture", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 11, name: "swap", kind: K_MSG, sub: 355, rep: false, omit: false },
    FieldRow { fnum: 12, name: "runningInUserNamespace", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "names", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 2, name: "sizeBytes", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "devicePath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "assigned", kind: K_MSG, sub: 215, rep: false, omit: false },
    FieldRow { fnum: 2, name: "active", kind: K_MSG, sub: 215, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastKnownGood", kind: K_MSG, sub: 215, rep: false, omit: false },
    FieldRow { fnum: 4, name: "error", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "features", kind: K_MSG, sub: 356, rep: false, omit: false },
    FieldRow { fnum: 1, name: "supplementalGroupsPolicy", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "ip", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "targetRef", kind: K_MSG, sub: 85, rep: false, omit: false },
    FieldRow { fnum: 3, name: "hostname", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "nodeName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "protocol", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "appProtocol", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "max", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "min", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "default", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "defaultRequest", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "maxLimitRequestRatio", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "matchExpressions", kind: K_MSG, sub: 357, rep: true, omit: true },
    FieldRow { fnum: 3, name: "hostPath", kind: K_MSG, sub: 358, rep: false, omit: false },
    FieldRow { fnum: 20, name: "local", kind: K_MSG, sub: 359, rep: false, omit: false },
    FieldRow { fnum: 1, name: "required", kind: K_MSG, sub: 306, rep: false, omit: false },
    FieldRow { fnum: 1, name: "limits", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "requests", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "apiGroup", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "apiGroup", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastProbeTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "targetVolumeAttributesClassName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "healthConditions", kind: K_MSG, sub: 350, rep: true, omit: true },
    FieldRow { fnum: 2, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "rollingUpdate", kind: K_MSG, sub: 360, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "lastUpdateTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "rollingUpdate", kind: K_MSG, sub: 361, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "rollingUpdate", kind: K_MSG, sub: 362, rep: false, omit: false },
    FieldRow { fnum: 1, name: "whenDeleted", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "whenScaled", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "start", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "rules", kind: K_MSG, sub: 363, rep: true, omit: false },
    FieldRow { fnum: 1, name: "rules", kind: K_MSG, sub: 364, rep: true, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastProbeTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "succeeded", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "failed", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 108, rep: false, omit: true },
    FieldRow { fnum: 3, name: "resource", kind: K_MSG, sub: 234, rep: false, omit: false },
    FieldRow { fnum: 4, name: "service", kind: K_MSG, sub: 365, rep: false, omit: false },
    FieldRow { fnum: 1, name: "hosts", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "secretName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "host", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "ingressRuleValue", kind: K_INLINE, sub: 366, rep: false, omit: false },
    FieldRow { fnum: 1, name: "ingress", kind: K_MSG, sub: 367, rep: true, omit: true },
    FieldRow { fnum: 1, name: "apiGroup", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "scope", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "ports", kind: K_MSG, sub: 368, rep: true, omit: true },
    FieldRow { fnum: 2, name: "from", kind: K_MSG, sub: 369, rep: true, omit: true },
    FieldRow { fnum: 1, name: "ports", kind: K_MSG, sub: 368, rep: true, omit: true },
    FieldRow { fnum: 2, name: "to", kind: K_MSG, sub: 369, rep: true, omit: true },
    FieldRow { fnum: 1, name: "group", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "resource", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "ready", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "serving", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "terminating", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "forZones", kind: K_MSG, sub: 370, rep: true, omit: true },
    FieldRow { fnum: 2, name: "forNodes", kind: K_MSG, sub: 371, rep: true, omit: true },
    FieldRow { fnum: 1, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "apiVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "apiVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "object", kind: K_MSG, sub: 372, rep: false, omit: false },
    FieldRow { fnum: 3, name: "pods", kind: K_MSG, sub: 373, rep: false, omit: false },
    FieldRow { fnum: 4, name: "resource", kind: K_MSG, sub: 374, rep: false, omit: false },
    FieldRow { fnum: 5, name: "external", kind: K_MSG, sub: 376, rep: false, omit: false },
    FieldRow { fnum: 7, name: "containerResource", kind: K_MSG, sub: 375, rep: false, omit: false },
    FieldRow { fnum: 1, name: "scaleUp", kind: K_MSG, sub: 377, rep: false, omit: false },
    FieldRow { fnum: 2, name: "scaleDown", kind: K_MSG, sub: 377, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "object", kind: K_MSG, sub: 378, rep: false, omit: false },
    FieldRow { fnum: 3, name: "pods", kind: K_MSG, sub: 379, rep: false, omit: false },
    FieldRow { fnum: 4, name: "resource", kind: K_MSG, sub: 380, rep: false, omit: false },
    FieldRow { fnum: 5, name: "external", kind: K_MSG, sub: 382, rep: false, omit: false },
    FieldRow { fnum: 7, name: "containerResource", kind: K_MSG, sub: 381, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "service", kind: K_MSG, sub: 383, rep: false, omit: false },
    FieldRow { fnum: 2, name: "caBundle", kind: K_BYTES, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "url", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "operations", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "rule", kind: K_INLINE, sub: 384, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "expression", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "apiVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "kind", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "namespaceSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 2, name: "objectSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 3, name: "resourceRules", kind: K_MSG, sub: 385, rep: true, omit: true },
    FieldRow { fnum: 4, name: "excludeResourceRules", kind: K_MSG, sub: 385, rep: true, omit: true },
    FieldRow { fnum: 7, name: "matchPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "expression", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "reason", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "messageExpression", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "valueExpression", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "expression", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "expressionWarnings", kind: K_MSG, sub: 386, rep: true, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "selector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 4, name: "parameterNotFoundAction", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "patchType", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "applyConfiguration", kind: K_MSG, sub: 387, rep: false, omit: false },
    FieldRow { fnum: 4, name: "jsonPatch", kind: K_MSG, sub: 388, rep: false, omit: false },
    FieldRow { fnum: 1, name: "kind", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "apiVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "uid", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "items", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "username", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "uid", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "groups", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "extra", kind: K_MAP_SM, sub: 389, rep: false, omit: true },
    FieldRow { fnum: 1, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "verb", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "group", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "version", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "resource", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "subresource", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "fieldSelector", kind: K_MSG, sub: 390, rep: false, omit: false },
    FieldRow { fnum: 9, name: "labelSelector", kind: K_MSG, sub: 391, rep: false, omit: false },
    FieldRow { fnum: 1, name: "path", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "verb", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "items", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "verbs", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 2, name: "apiGroups", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 3, name: "resources", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "resourceNames", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "verbs", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 2, name: "nonResourceURLs", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "values", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 1, name: "persistentVolumeName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "inlineVolumeSpec", kind: K_MSG, sub: 95, rep: false, omit: false },
    FieldRow { fnum: 1, name: "time", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "errorCode", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "audience", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "expirationSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "nodeID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "topologyKeys", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 4, name: "allocatable", kind: K_MSG, sub: 392, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "healthConditions", kind: K_MSG, sub: 393, rep: true, omit: true },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "operator", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "values", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "items", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "lastUpdateTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "group", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "resource", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "cel", kind: K_MSG, sub: 394, rep: false, omit: false },
    FieldRow { fnum: 1, name: "deviceConfiguration", kind: K_INLINE, sub: 395, rep: false, omit: false },
    FieldRow { fnum: 1, name: "requests", kind: K_MSG, sub: 396, rep: true, omit: false },
    FieldRow { fnum: 2, name: "constraints", kind: K_MSG, sub: 397, rep: true, omit: true },
    FieldRow { fnum: 3, name: "config", kind: K_MSG, sub: 398, rep: true, omit: true },
    FieldRow { fnum: 1, name: "devices", kind: K_MSG, sub: 399, rep: false, omit: true },
    FieldRow { fnum: 3, name: "nodeSelector", kind: K_MSG, sub: 306, rep: false, omit: false },
    FieldRow { fnum: 5, name: "allocationTimestamp", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "apiGroup", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "resource", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "uid", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "driver", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "pool", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "device", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "conditions", kind: K_MSG, sub: 212, rep: true, omit: false },
    FieldRow { fnum: 5, name: "data", kind: K_RAW_EXT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "networkData", kind: K_MSG, sub: 400, rep: false, omit: false },
    FieldRow { fnum: 7, name: "shareID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "generation", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "resourceSliceCount", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "nodeSelectorTerms", kind: K_MSG, sub: 401, rep: true, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "attributes", kind: K_MAP_SM, sub: 402, rep: false, omit: true },
    FieldRow { fnum: 3, name: "capacity", kind: K_MAP_SM, sub: 403, rep: false, omit: true },
    FieldRow { fnum: 4, name: "consumesCounters", kind: K_MSG, sub: 404, rep: true, omit: true },
    FieldRow { fnum: 5, name: "nodeName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "nodeSelector", kind: K_MSG, sub: 306, rep: false, omit: false },
    FieldRow { fnum: 7, name: "allNodes", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "taints", kind: K_MSG, sub: 405, rep: true, omit: true },
    FieldRow { fnum: 9, name: "bindsToNode", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "bindingConditions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 11, name: "bindingFailureConditions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 12, name: "allowMultipleAllocations", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 14, name: "nodeAllocatableResources", kind: K_MAP_SM, sub: 406, rep: false, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "counters", kind: K_MAP_SM, sub: 407, rep: false, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "subjects", kind: K_MSG, sub: 408, rep: true, omit: false },
    FieldRow { fnum: 2, name: "resourceRules", kind: K_MSG, sub: 409, rep: true, omit: true },
    FieldRow { fnum: 3, name: "nonResourceRules", kind: K_MSG, sub: 410, rep: true, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "nominalConcurrencyShares", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "limitResponse", kind: K_MSG, sub: 411, rep: false, omit: true },
    FieldRow { fnum: 3, name: "lendablePercent", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "borrowingLimitPercent", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "nominalConcurrencyShares", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "lendablePercent", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "plural", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "singular", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "shortNames", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "listKind", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "categories", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "served", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "storage", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "schema", kind: K_MSG, sub: 412, rep: false, omit: false },
    FieldRow { fnum: 5, name: "subresources", kind: K_MSG, sub: 413, rep: false, omit: false },
    FieldRow { fnum: 6, name: "additionalPrinterColumns", kind: K_MSG, sub: 414, rep: true, omit: true },
    FieldRow { fnum: 7, name: "deprecated", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "deprecationWarning", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 9, name: "selectableFields", kind: K_MSG, sub: 415, rep: true, omit: true },
    FieldRow { fnum: 1, name: "strategy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "webhook", kind: K_MSG, sub: 416, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "observedGeneration", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "hostPath", kind: K_MSG, sub: 358, rep: false, omit: false },
    FieldRow { fnum: 2, name: "emptyDir", kind: K_MSG, sub: 417, rep: false, omit: false },
    FieldRow { fnum: 6, name: "secret", kind: K_MSG, sub: 418, rep: false, omit: false },
    FieldRow { fnum: 10, name: "persistentVolumeClaim", kind: K_MSG, sub: 419, rep: false, omit: false },
    FieldRow { fnum: 16, name: "downwardAPI", kind: K_MSG, sub: 420, rep: false, omit: false },
    FieldRow { fnum: 19, name: "configMap", kind: K_MSG, sub: 421, rep: false, omit: false },
    FieldRow { fnum: 26, name: "projected", kind: K_MSG, sub: 422, rep: false, omit: false },
    FieldRow { fnum: 28, name: "csi", kind: K_MSG, sub: 423, rep: false, omit: false },
    FieldRow { fnum: 29, name: "ephemeral", kind: K_MSG, sub: 424, rep: false, omit: false },
    FieldRow { fnum: 30, name: "image", kind: K_MSG, sub: 425, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "hostPort", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "containerPort", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "protocol", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "hostIP", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "prefix", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "configMapRef", kind: K_MSG, sub: 426, rep: false, omit: false },
    FieldRow { fnum: 3, name: "secretRef", kind: K_MSG, sub: 427, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "value", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "valueFrom", kind: K_MSG, sub: 428, rep: false, omit: false },
    FieldRow { fnum: 1, name: "resourceName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "restartPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "action", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "exitCodes", kind: K_MSG, sub: 429, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "readOnly", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "mountPath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "subPath", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "mountPropagation", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "subPathExpr", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "recursiveReadOnly", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "bindMountOptions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "devicePath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "handler", kind: K_INLINE, sub: 430, rep: false, omit: false },
    FieldRow { fnum: 2, name: "initialDelaySeconds", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "timeoutSeconds", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "periodSeconds", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "successThreshold", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "failureThreshold", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "terminationGracePeriodSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "postStart", kind: K_MSG, sub: 431, rep: false, omit: false },
    FieldRow { fnum: 2, name: "preStop", kind: K_MSG, sub: 431, rep: false, omit: false },
    FieldRow { fnum: 3, name: "stopSignal", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "capabilities", kind: K_MSG, sub: 432, rep: false, omit: false },
    FieldRow { fnum: 2, name: "privileged", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "seLinuxOptions", kind: K_MSG, sub: 334, rep: false, omit: false },
    FieldRow { fnum: 4, name: "runAsUser", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "runAsNonRoot", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "readOnlyRootFilesystem", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 7, name: "allowPrivilegeEscalation", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 8, name: "runAsGroup", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 9, name: "procMount", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 11, name: "seccompProfile", kind: K_MSG, sub: 336, rep: false, omit: false },
    FieldRow { fnum: 12, name: "appArmorProfile", kind: K_MSG, sub: 337, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "image", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "command", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "args", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 5, name: "workingDir", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "ports", kind: K_MSG, sub: 323, rep: true, omit: true },
    FieldRow { fnum: 7, name: "env", kind: K_MSG, sub: 325, rep: true, omit: true },
    FieldRow { fnum: 8, name: "resources", kind: K_MSG, sub: 198, rep: false, omit: true },
    FieldRow { fnum: 9, name: "volumeMounts", kind: K_MSG, sub: 328, rep: true, omit: true },
    FieldRow { fnum: 10, name: "livenessProbe", kind: K_MSG, sub: 330, rep: false, omit: false },
    FieldRow { fnum: 11, name: "readinessProbe", kind: K_MSG, sub: 330, rep: false, omit: false },
    FieldRow { fnum: 12, name: "lifecycle", kind: K_MSG, sub: 331, rep: false, omit: false },
    FieldRow { fnum: 13, name: "terminationMessagePath", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 14, name: "imagePullPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 15, name: "securityContext", kind: K_MSG, sub: 332, rep: false, omit: false },
    FieldRow { fnum: 16, name: "stdin", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 17, name: "stdinOnce", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 18, name: "tty", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 19, name: "envFrom", kind: K_MSG, sub: 324, rep: true, omit: true },
    FieldRow { fnum: 20, name: "terminationMessagePolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 21, name: "volumeDevices", kind: K_MSG, sub: 329, rep: true, omit: true },
    FieldRow { fnum: 22, name: "startupProbe", kind: K_MSG, sub: 330, rep: false, omit: false },
    FieldRow { fnum: 23, name: "resizePolicy", kind: K_MSG, sub: 326, rep: true, omit: true },
    FieldRow { fnum: 24, name: "restartPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 25, name: "restartPolicyRules", kind: K_MSG, sub: 327, rep: true, omit: true },
    FieldRow { fnum: 1, name: "user", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "role", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "level", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "value", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "localhostProfile", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "localhostProfile", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "requiredDuringSchedulingIgnoredDuringExecution", kind: K_MSG, sub: 306, rep: false, omit: false },
    FieldRow { fnum: 2, name: "preferredDuringSchedulingIgnoredDuringExecution", kind: K_MSG, sub: 433, rep: true, omit: true },
    FieldRow { fnum: 1, name: "requiredDuringSchedulingIgnoredDuringExecution", kind: K_MSG, sub: 434, rep: true, omit: true },
    FieldRow { fnum: 2, name: "preferredDuringSchedulingIgnoredDuringExecution", kind: K_MSG, sub: 435, rep: true, omit: true },
    FieldRow { fnum: 1, name: "requiredDuringSchedulingIgnoredDuringExecution", kind: K_MSG, sub: 434, rep: true, omit: true },
    FieldRow { fnum: 2, name: "preferredDuringSchedulingIgnoredDuringExecution", kind: K_MSG, sub: 435, rep: true, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "value", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "request", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "waiting", kind: K_MSG, sub: 436, rep: false, omit: false },
    FieldRow { fnum: 2, name: "running", kind: K_MSG, sub: 437, rep: false, omit: false },
    FieldRow { fnum: 3, name: "terminated", kind: K_MSG, sub: 438, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "mountPath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "readOnly", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "recursiveReadOnly", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "volumeStatus", kind: K_MSG, sub: 439, rep: false, omit: false },
    FieldRow { fnum: 1, name: "linux", kind: K_MSG, sub: 440, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "resources", kind: K_MSG, sub: 441, rep: true, omit: true },
    FieldRow { fnum: 1, name: "containerName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "resourceName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "requestName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "quantity", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "perPod", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "perContainer", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "reason", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "timeoutSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "ip", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "hostname", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "ipMode", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "ports", kind: K_MSG, sub: 442, rep: true, omit: true },
    FieldRow { fnum: 1, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "uid", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "resourceVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "kubeletConfigKey", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "Port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "capacity", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "recursiveReadOnlyMounts", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "userNamespaces", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "scopeName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "operator", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "values", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "path", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "path", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "fsType", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "maxUnavailable", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "maxSurge", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "maxUnavailable", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "maxSurge", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "partition", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "maxUnavailable", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "action", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "onExitCodes", kind: K_MSG, sub: 443, rep: false, omit: false },
    FieldRow { fnum: 3, name: "onPodConditions", kind: K_MSG, sub: 444, rep: true, omit: true },
    FieldRow { fnum: 1, name: "succeededIndexes", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "succeededCount", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "port", kind: K_MSG, sub: 445, rep: false, omit: true },
    FieldRow { fnum: 1, name: "http", kind: K_MSG, sub: 446, rep: false, omit: false },
    FieldRow { fnum: 1, name: "ip", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "hostname", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "ports", kind: K_MSG, sub: 447, rep: true, omit: true },
    FieldRow { fnum: 1, name: "protocol", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "port", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "endPort", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "podSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 2, name: "namespaceSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 3, name: "ipBlock", kind: K_MSG, sub: 448, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "describedObject", kind: K_MSG, sub: 265, rep: false, omit: false },
    FieldRow { fnum: 2, name: "target", kind: K_MSG, sub: 449, rep: false, omit: false },
    FieldRow { fnum: 3, name: "metric", kind: K_MSG, sub: 450, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metric", kind: K_MSG, sub: 450, rep: false, omit: false },
    FieldRow { fnum: 2, name: "target", kind: K_MSG, sub: 449, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "target", kind: K_MSG, sub: 449, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "target", kind: K_MSG, sub: 449, rep: false, omit: false },
    FieldRow { fnum: 3, name: "container", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metric", kind: K_MSG, sub: 450, rep: false, omit: false },
    FieldRow { fnum: 2, name: "target", kind: K_MSG, sub: 449, rep: false, omit: false },
    FieldRow { fnum: 1, name: "selectPolicy", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "policies", kind: K_MSG, sub: 451, rep: true, omit: true },
    FieldRow { fnum: 3, name: "stabilizationWindowSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "tolerance", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metric", kind: K_MSG, sub: 450, rep: false, omit: false },
    FieldRow { fnum: 2, name: "current", kind: K_MSG, sub: 452, rep: false, omit: false },
    FieldRow { fnum: 3, name: "describedObject", kind: K_MSG, sub: 265, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metric", kind: K_MSG, sub: 450, rep: false, omit: false },
    FieldRow { fnum: 2, name: "current", kind: K_MSG, sub: 452, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "current", kind: K_MSG, sub: 452, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "current", kind: K_MSG, sub: 452, rep: false, omit: false },
    FieldRow { fnum: 3, name: "container", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metric", kind: K_MSG, sub: 450, rep: false, omit: false },
    FieldRow { fnum: 2, name: "current", kind: K_MSG, sub: 452, rep: false, omit: false },
    FieldRow { fnum: 1, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "path", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "apiGroups", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "apiVersions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 3, name: "resources", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "scope", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "resourceNames", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "ruleWithOperations", kind: K_INLINE, sub: 271, rep: false, omit: false },
    FieldRow { fnum: 2, name: "fieldRef", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "warning", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "expression", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "expression", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "items", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "rawSelector", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "requirements", kind: K_MSG, sub: 453, rep: true, omit: true },
    FieldRow { fnum: 1, name: "rawSelector", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "requirements", kind: K_MSG, sub: 295, rep: true, omit: true },
    FieldRow { fnum: 1, name: "count", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "reason", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "accessMode", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "volumeMode", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "lastTransitionTime", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "expression", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "opaque", kind: K_MSG, sub: 454, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "exactly", kind: K_MSG, sub: 455, rep: false, omit: false },
    FieldRow { fnum: 3, name: "firstAvailable", kind: K_MSG, sub: 456, rep: true, omit: true },
    FieldRow { fnum: 1, name: "requests", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "matchAttribute", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "distinctAttribute", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "requests", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "deviceConfiguration", kind: K_INLINE, sub: 395, rep: false, omit: false },
    FieldRow { fnum: 1, name: "results", kind: K_MSG, sub: 457, rep: true, omit: true },
    FieldRow { fnum: 2, name: "config", kind: K_MSG, sub: 458, rep: true, omit: true },
    FieldRow { fnum: 1, name: "interfaceName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "ips", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 3, name: "hardwareAddress", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "matchExpressions", kind: K_MSG, sub: 459, rep: true, omit: true },
    FieldRow { fnum: 2, name: "matchFields", kind: K_MSG, sub: 459, rep: true, omit: true },
    FieldRow { fnum: 2, name: "int", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "bool", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "string", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "version", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "ints", kind: K_INT, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 7, name: "bools", kind: K_BOOL, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 8, name: "strings", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 9, name: "versions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "value", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "requestPolicy", kind: K_MSG, sub: 460, rep: false, omit: false },
    FieldRow { fnum: 1, name: "counterSet", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "counters", kind: K_MAP_SM, sub: 407, rep: false, omit: true },
    FieldRow { fnum: 3, name: "compatibilityGroups", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "value", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "effect", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "timeAdded", kind: K_TIME, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "mapping", kind: K_MSG, sub: 461, rep: false, omit: false },
    FieldRow { fnum: 4, name: "overhead", kind: K_MSG, sub: 462, rep: false, omit: false },
    FieldRow { fnum: 1, name: "value", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "kind", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "user", kind: K_MSG, sub: 463, rep: false, omit: false },
    FieldRow { fnum: 3, name: "group", kind: K_MSG, sub: 464, rep: false, omit: false },
    FieldRow { fnum: 4, name: "serviceAccount", kind: K_MSG, sub: 465, rep: false, omit: false },
    FieldRow { fnum: 1, name: "verbs", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 2, name: "apiGroups", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 3, name: "resources", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 4, name: "clusterScope", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "namespaces", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 1, name: "verbs", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 6, name: "nonResourceURLs", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "queuing", kind: K_MSG, sub: 466, rep: false, omit: false },
    FieldRow { fnum: 1, name: "openAPIV3Schema", kind: K_MSG, sub: 467, rep: false, omit: false },
    FieldRow { fnum: 1, name: "status", kind: K_MSG, sub: 468, rep: false, omit: false },
    FieldRow { fnum: 2, name: "scale", kind: K_MSG, sub: 469, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "format", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "description", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "priority", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "jsonPath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "jsonPath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "clientConfig", kind: K_MSG, sub: 470, rep: false, omit: false },
    FieldRow { fnum: 3, name: "conversionReviewVersions", kind: K_STR, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 1, name: "medium", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "sizeLimit", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "mode", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "secretName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "items", kind: K_MSG, sub: 471, rep: true, omit: true },
    FieldRow { fnum: 3, name: "defaultMode", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "defaultUser", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "claimName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "readOnly", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "items", kind: K_MSG, sub: 472, rep: true, omit: true },
    FieldRow { fnum: 2, name: "defaultMode", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "defaultUser", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "localObjectReference", kind: K_INLINE, sub: 86, rep: false, omit: false },
    FieldRow { fnum: 2, name: "items", kind: K_MSG, sub: 471, rep: true, omit: true },
    FieldRow { fnum: 3, name: "defaultMode", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "defaultUser", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "sources", kind: K_MSG, sub: 473, rep: true, omit: false },
    FieldRow { fnum: 2, name: "defaultMode", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "defaultUser", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "driver", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "readOnly", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "fsType", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "volumeAttributes", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "nodePublishSecretRef", kind: K_MSG, sub: 86, rep: false, omit: false },
    FieldRow { fnum: 1, name: "volumeClaimTemplate", kind: K_MSG, sub: 474, rep: false, omit: false },
    FieldRow { fnum: 1, name: "reference", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "pullPolicy", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "localObjectReference", kind: K_INLINE, sub: 86, rep: false, omit: false },
    FieldRow { fnum: 2, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "localObjectReference", kind: K_INLINE, sub: 86, rep: false, omit: false },
    FieldRow { fnum: 2, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "fieldRef", kind: K_MSG, sub: 475, rep: false, omit: false },
    FieldRow { fnum: 2, name: "resourceFieldRef", kind: K_MSG, sub: 476, rep: false, omit: false },
    FieldRow { fnum: 3, name: "configMapKeyRef", kind: K_MSG, sub: 477, rep: false, omit: false },
    FieldRow { fnum: 4, name: "secretKeyRef", kind: K_MSG, sub: 478, rep: false, omit: false },
    FieldRow { fnum: 5, name: "fileKeyRef", kind: K_MSG, sub: 479, rep: false, omit: false },
    FieldRow { fnum: 1, name: "operator", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "values", kind: K_INT, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "exec", kind: K_MSG, sub: 480, rep: false, omit: false },
    FieldRow { fnum: 2, name: "httpGet", kind: K_MSG, sub: 481, rep: false, omit: false },
    FieldRow { fnum: 3, name: "tcpSocket", kind: K_MSG, sub: 482, rep: false, omit: false },
    FieldRow { fnum: 4, name: "grpc", kind: K_MSG, sub: 483, rep: false, omit: false },
    FieldRow { fnum: 1, name: "exec", kind: K_MSG, sub: 480, rep: false, omit: false },
    FieldRow { fnum: 2, name: "httpGet", kind: K_MSG, sub: 481, rep: false, omit: false },
    FieldRow { fnum: 3, name: "tcpSocket", kind: K_MSG, sub: 482, rep: false, omit: false },
    FieldRow { fnum: 4, name: "sleep", kind: K_MSG, sub: 484, rep: false, omit: false },
    FieldRow { fnum: 1, name: "add", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 2, name: "drop", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "weight", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "preference", kind: K_MSG, sub: 401, rep: false, omit: false },
    FieldRow { fnum: 1, name: "labelSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 2, name: "namespaces", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 3, name: "topologyKey", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "namespaceSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 5, name: "matchLabelKeys", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 6, name: "mismatchLabelKeys", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "weight", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "podAffinityTerm", kind: K_MSG, sub: 434, rep: false, omit: false },
    FieldRow { fnum: 1, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "startedAt", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "exitCode", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "signal", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "startedAt", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "finishedAt", kind: K_TIME, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "containerID", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "image", kind: K_MSG, sub: 485, rep: false, omit: false },
    FieldRow { fnum: 1, name: "uid", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "gid", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "supplementalGroups", kind: K_INT, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "resourceID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "health", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "message", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "protocol", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "error", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "containerName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "operator", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "values", kind: K_INT, sub: 0, rep: true, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "status", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "number", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "paths", kind: K_MSG, sub: 486, rep: true, omit: false },
    FieldRow { fnum: 1, name: "port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "protocol", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "error", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "cidr", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "except", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "value", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "averageValue", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "averageUtilization", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "selector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 1, name: "type", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "value", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "periodSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "value", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "averageValue", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "averageUtilization", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "operator", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "values", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "driver", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "parameters", kind: K_RAW_EXT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "deviceClassName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "selectors", kind: K_MSG, sub: 299, rep: true, omit: true },
    FieldRow { fnum: 3, name: "allocationMode", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "count", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "adminAccess", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "tolerations", kind: K_MSG, sub: 487, rep: true, omit: true },
    FieldRow { fnum: 7, name: "capacity", kind: K_MSG, sub: 488, rep: false, omit: false },
    FieldRow { fnum: 8, name: "derivedAttributes", kind: K_MSG, sub: 489, rep: true, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "deviceClassName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "selectors", kind: K_MSG, sub: 299, rep: true, omit: true },
    FieldRow { fnum: 4, name: "allocationMode", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "count", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "tolerations", kind: K_MSG, sub: 487, rep: true, omit: true },
    FieldRow { fnum: 7, name: "capacity", kind: K_MSG, sub: 488, rep: false, omit: false },
    FieldRow { fnum: 8, name: "derivedAttributes", kind: K_MSG, sub: 489, rep: true, omit: true },
    FieldRow { fnum: 1, name: "request", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "driver", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "pool", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "device", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "adminAccess", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "tolerations", kind: K_MSG, sub: 487, rep: true, omit: true },
    FieldRow { fnum: 7, name: "bindingConditions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 8, name: "bindingFailureConditions", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 9, name: "shareID", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 10, name: "consumedCapacity", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 11, name: "skipNodeOperations", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "source", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "requests", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 3, name: "deviceConfiguration", kind: K_INLINE, sub: 395, rep: false, omit: false },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "operator", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "values", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "default", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "validValues", kind: K_QUANTITY, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 4, name: "validRange", kind: K_MSG, sub: 490, rep: false, omit: false },
    FieldRow { fnum: 1, name: "capacityKey", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "capacityMultiplier", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "deviceMultiplier", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "perPod", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "perContainer", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "queues", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "handSize", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "queueLengthLimit", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "id", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "schema", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "ref", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "description", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "format", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "title", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "default", kind: K_RAW_EXT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 9, name: "maximum", kind: K_FLOAT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 10, name: "exclusiveMaximum", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 11, name: "minimum", kind: K_FLOAT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 12, name: "exclusiveMinimum", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 13, name: "maxLength", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 14, name: "minLength", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 15, name: "pattern", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 16, name: "maxItems", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 17, name: "minItems", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 18, name: "uniqueItems", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 19, name: "multipleOf", kind: K_FLOAT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 20, name: "enum", kind: K_RAW_EXT, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 21, name: "maxProperties", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 22, name: "minProperties", kind: K_INT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 23, name: "required", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 24, name: "items", kind: K_MSG, sub: 491, rep: false, omit: true },
    FieldRow { fnum: 25, name: "allOf", kind: K_MSG, sub: 467, rep: true, omit: true },
    FieldRow { fnum: 26, name: "oneOf", kind: K_MSG, sub: 467, rep: true, omit: true },
    FieldRow { fnum: 27, name: "anyOf", kind: K_MSG, sub: 467, rep: true, omit: true },
    FieldRow { fnum: 28, name: "not", kind: K_MSG, sub: 467, rep: false, omit: true },
    FieldRow { fnum: 29, name: "properties", kind: K_MAP_SM, sub: 467, rep: false, omit: true },
    FieldRow { fnum: 30, name: "additionalProperties", kind: K_MSG, sub: 492, rep: false, omit: true },
    FieldRow { fnum: 31, name: "patternProperties", kind: K_MAP_SM, sub: 467, rep: false, omit: true },
    FieldRow { fnum: 32, name: "dependencies", kind: K_MAP_SM, sub: 493, rep: false, omit: true },
    FieldRow { fnum: 33, name: "additionalItems", kind: K_MSG, sub: 492, rep: false, omit: true },
    FieldRow { fnum: 34, name: "definitions", kind: K_MAP_SM, sub: 467, rep: false, omit: true },
    FieldRow { fnum: 35, name: "externalDocs", kind: K_MSG, sub: 494, rep: false, omit: true },
    FieldRow { fnum: 36, name: "example", kind: K_RAW_EXT, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 37, name: "nullable", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 38, name: "x-kubernetes-preserve-unknown-fields", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 39, name: "x-kubernetes-embedded-resource", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 40, name: "x-kubernetes-int-or-string", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 41, name: "x-kubernetes-list-map-keys", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 42, name: "x-kubernetes-list-type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 43, name: "x-kubernetes-map-type", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 44, name: "x-kubernetes-validations", kind: K_MSG, sub: 495, rep: true, omit: true },
    FieldRow { fnum: 1, name: "specReplicasPath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "statusReplicasPath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "labelSelectorPath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "service", kind: K_MSG, sub: 496, rep: false, omit: false },
    FieldRow { fnum: 2, name: "caBundle", kind: K_BYTES, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "url", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "path", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "mode", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "user", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "path", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "fieldRef", kind: K_MSG, sub: 475, rep: false, omit: false },
    FieldRow { fnum: 3, name: "resourceFieldRef", kind: K_MSG, sub: 476, rep: false, omit: false },
    FieldRow { fnum: 4, name: "mode", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "user", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "secret", kind: K_MSG, sub: 497, rep: false, omit: false },
    FieldRow { fnum: 2, name: "downwardAPI", kind: K_MSG, sub: 498, rep: false, omit: false },
    FieldRow { fnum: 3, name: "configMap", kind: K_MSG, sub: 499, rep: false, omit: false },
    FieldRow { fnum: 4, name: "serviceAccountToken", kind: K_MSG, sub: 500, rep: false, omit: false },
    FieldRow { fnum: 5, name: "clusterTrustBundle", kind: K_MSG, sub: 501, rep: false, omit: false },
    FieldRow { fnum: 6, name: "podCertificate", kind: K_MSG, sub: 502, rep: false, omit: false },
    FieldRow { fnum: 1, name: "metadata", kind: K_MSG, sub: 76, rep: false, omit: true },
    FieldRow { fnum: 2, name: "spec", kind: K_MSG, sub: 97, rep: false, omit: false },
    FieldRow { fnum: 1, name: "apiVersion", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "fieldPath", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "containerName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "resource", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "divisor", kind: K_QUANTITY, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "localObjectReference", kind: K_INLINE, sub: 86, rep: false, omit: false },
    FieldRow { fnum: 2, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "localObjectReference", kind: K_INLINE, sub: 86, rep: false, omit: false },
    FieldRow { fnum: 2, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "volumeName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "path", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "key", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "command", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "path", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "port", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "host", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "scheme", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "httpHeaders", kind: K_MSG, sub: 503, rep: true, omit: true },
    FieldRow { fnum: 6, name: "protocol", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "port", kind: K_INTSTR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "host", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "service", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "mode", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "seconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "imageRef", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "path", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "backend", kind: K_MSG, sub: 254, rep: false, omit: false },
    FieldRow { fnum: 3, name: "pathType", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "key", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "operator", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "value", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "effect", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "tolerationSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "requests", kind: K_MAP_SQ, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "expression", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "min", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "max", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "step", kind: K_QUANTITY, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "schema", kind: K_MSG, sub: 467, rep: false, omit: true },
    FieldRow { fnum: 2, name: "jSONSchemas", kind: K_MSG, sub: 467, rep: true, omit: true },
    FieldRow { fnum: 1, name: "allows", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "schema", kind: K_MSG, sub: 467, rep: false, omit: true },
    FieldRow { fnum: 1, name: "schema", kind: K_MSG, sub: 467, rep: false, omit: true },
    FieldRow { fnum: 2, name: "property", kind: K_STR, sub: 0, rep: true, omit: true },
    FieldRow { fnum: 1, name: "description", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "url", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "rule", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "message", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "messageExpression", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 4, name: "reason", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "fieldPath", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "optionalOldSelf", kind: K_BOOL, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 1, name: "namespace", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "path", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "port", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "localObjectReference", kind: K_INLINE, sub: 86, rep: false, omit: false },
    FieldRow { fnum: 2, name: "items", kind: K_MSG, sub: 471, rep: true, omit: true },
    FieldRow { fnum: 4, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "items", kind: K_MSG, sub: 472, rep: true, omit: true },
    FieldRow { fnum: 1, name: "localObjectReference", kind: K_INLINE, sub: 86, rep: false, omit: false },
    FieldRow { fnum: 2, name: "items", kind: K_MSG, sub: 471, rep: true, omit: true },
    FieldRow { fnum: 4, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "audience", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "expirationSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "path", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "user", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "signerName", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 3, name: "labelSelector", kind: K_MSG, sub: 157, rep: false, omit: false },
    FieldRow { fnum: 4, name: "path", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 5, name: "optional", kind: K_BOOL, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 6, name: "user", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "signerName", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 2, name: "keyType", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 3, name: "maxExpirationSeconds", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 4, name: "credentialBundlePath", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 5, name: "keyPath", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 6, name: "certificateChainPath", kind: K_STR, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 7, name: "userAnnotations", kind: K_MAP_SS, sub: 0, rep: false, omit: true },
    FieldRow { fnum: 8, name: "user", kind: K_INT, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 1, name: "name", kind: K_STR, sub: 0, rep: false, omit: false },
    FieldRow { fnum: 2, name: "value", kind: K_STR, sub: 0, rep: false, omit: false },
];

fn lookup_field(mid: i32, fnum: u32) -> FieldDef {
    if mid == 124 && fnum == 2 {
        return FieldDef { name: "disruptedPods", kind: K_MAP_ST, sub: 0, rep: false, omit: true };
    }
    if mid <= 0 || mid >= 505 { return FieldDef { .. }; }
    var lo = MSG_START[mid];
    var hi = MSG_END[mid] - 1;
    while lo <= hi {
        let m = lo + ((hi - lo) / 2);
        let r = FIELD_ROWS[m];
        if r.fnum == fnum {
            return FieldDef { name: r.name, kind: r.kind, sub: r.sub, rep: r.rep, omit: r.omit };
        }
        if r.fnum < fnum { lo = m + 1; } else { hi = m - 1; }
    }
    return FieldDef { .. };
}


fn read_varint_u64(buf: const u8[:], pos: i64, end: i64) -> u64, i64, bool {
    var val: u64 = 0;
    var shift: u32 = 0;
    var p = pos;
    while p < end && shift < 64 {
        let b = buf[p] as u64;
        p += 1;
        val = val | ((b & 0x7f) << shift);
        if (b & 0x80) == 0 { return val, p, true; }
        shift += 7;
    }
    return 0, pos, false;
}

fn format_rfc3339(secs: i64, out: u8[>..]&, micro: bool = false, nanos: i64 = 0) {
    // Civil date from Unix epoch seconds (Howard Hinnant algorithm; handles pre-1970 negative timestamps)
    let days = if secs >= 0 { secs / 86400 } else { (secs - 86399) / 86400 };
    let rem = secs - days * 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y0 = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    let y = y0 + (if m <= 2 { 1 } else { 0 });
    out.push('"');
    if y < 1000 { out.push('0'); }
    if y < 100 { out.push('0'); }
    if y < 10 { out.push('0'); }
    format(out, y); out.push('-');
    if m < 10 { out.push('0'); }
    format(out, m); out.push('-');
    if d < 10 { out.push('0'); }
    format(out, d); out.push('T');
    if hh < 10 { out.push('0'); }
    format(out, hh); out.push(':');
    if mm < 10 { out.push('0'); }
    format(out, mm); out.push(':');
    if ss < 10 { out.push('0'); }
    format(out, ss);
    if micro {
        var us = nanos / 1000;
        if us < 0 || us >= 1000000 { us = 0; }
        out.push('.');
        if us < 100000 { out.push('0'); }
        if us < 10000 { out.push('0'); }
        if us < 1000 { out.push('0'); }
        if us < 100 { out.push('0'); }
        if us < 10 { out.push('0'); }
        format(out, us);
    }
    out.append("Z\"");
}

fn decode_quantity(buf: const u8[:], out: u8[>..]&) -> bool {
    var s: u8[>..] = [];
    if !api_write::pb_part(buf, 1, s) { return false; }
    json::format_string(out, s[..]);
    return true;
}

fn decode_intstr(buf: const u8[:], out: u8[>..]&) -> bool {
    var kind: u64 = 0;
    var ival: i64 = 0;
    var sval: u8[>..] = [];
    var p: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return false; }
        if tag == 1 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            kind = v; p = np;
        } else if tag == 2 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            ival = v as i64; p = np;
        } else if tag == 3 && wt == krun_cri::PB_WIRE_BYTES {
            let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, next, buf.len);
            if !bok { return false; }
            sval.clear(); sval.append(buf[st..st+ln]); p = np;
        } else {
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return false; }
            p = np;
        }
    }
    if kind == 1 {
        json::format_string(out, sval[..]);
    } else {
        format(out, ival);
    }
    return true;
}

fn decode_time(buf: const u8[:], out: u8[>..]&, micro: bool = false) -> bool {
    var secs: i64 = 0;
    var nanos: i64 = 0;
    var p: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return false; }
        if tag == 1 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            secs = v as i64; p = np;
        } else if tag == 2 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            nanos = v as i64; p = np;
        } else {
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return false; }
            p = np;
        }
    }
    if secs == 0 && nanos == 0 { out.append("null"); return true; }
    format_rfc3339(secs, out, micro, nanos);
    return true;
}

fn decode_duration(buf: const u8[:], out: u8[>..]&) -> bool {
    var ns: i64 = 0;
    var p: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return false; }
        if tag == 1 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            ns = v as i64; p = np;
        } else {
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return false; }
            p = np;
        }
    }
    out.push('"');
    format(out, ns / 1000000000);
    out.append("s\"");
    return true;
}

fn decode_raw_ext(buf: const u8[:], out: u8[>..]&) -> bool {
    var raw: u8[>..] = [];
    if !api_write::pb_part(buf, 1, raw) { return false; }
    if raw.len == 0 { out.append("{}"); return true; }
    out.append(raw[..]);
    return true;
}

recursive fn decode_single_val(buf: const u8[:], val_pos: i64, wt: u32, f: const FieldDef&, out: u8[>..]&, depth: i32) -> i64, bool {
    if f.kind == K_STR {
        if wt != krun_cri::PB_WIRE_BYTES { return val_pos, false; }
        let st, ln, np, ok = krun_cri::pb_read_bytes_range(buf, val_pos, buf.len);
        if !ok { return val_pos, false; }
        json::format_string(out, buf[st..st+ln]);
        return np, true;
    }
    if f.kind == K_BYTES {
        if wt != krun_cri::PB_WIRE_BYTES { return val_pos, false; }
        let st, ln, np, ok = krun_cri::pb_read_bytes_range(buf, val_pos, buf.len);
        if !ok { return val_pos, false; }
        var b64: u8[>..] = [];
        base64::encode(b64, buf[st..st+ln]);
        json::format_string(out, b64[..]);
        return np, true;
    }
    if f.kind == K_INT || f.kind == K_UINT || f.kind == K_SINT || f.kind == K_BOOL {
        if wt != krun_cri::PB_WIRE_VARINT { return val_pos, false; }
        let v, np, ok = read_varint_u64(buf, val_pos, buf.len);
        if !ok { return val_pos, false; }
        if f.kind == K_BOOL {
            if v > 1 { return val_pos, false; }
            out.append(if v != 0 { "true" } else { "false" });
        } else if f.kind == K_UINT {
            format(out, v);
        } else if f.kind == K_SINT {
            let zz = ((v >> 1) as i64) ^ -((v & 1) as i64);
            format(out, zz);
        } else {
            format(out, v as i64);
        }
        return np, true;
    }
    if f.kind == K_FLOAT {
        if wt == 1 {
            if val_pos + 8 > buf.len { return val_pos, false; }
            out.append("0");
            return val_pos + 8, true;
        }
        if wt == 5 {
            if val_pos + 4 > buf.len { return val_pos, false; }
            out.append("0");
            return val_pos + 4, true;
        }
        return val_pos, false;
    }
    if wt != krun_cri::PB_WIRE_BYTES { return val_pos, false; }
    let st, ln, np, ok = krun_cri::pb_read_bytes_range(buf, val_pos, buf.len);
    if !ok { return val_pos, false; }
    let sub_buf = buf[st..st+ln];
    if f.kind == K_QUANTITY { return np, decode_quantity(sub_buf, out); }
    if f.kind == K_INTSTR { return np, decode_intstr(sub_buf, out); }
    if f.kind == K_TIME {
        let is_micro = f.name == "eventTime" || f.name == "acquireTime" || f.name == "renewTime" || f.name == "lastObservedTime";
        return np, decode_time(sub_buf, out, is_micro);
    }
    if f.kind == K_DURATION { return np, decode_duration(sub_buf, out); }
    if f.kind == K_RAW_EXT { return np, decode_raw_ext(sub_buf, out); }
    if f.kind == K_MSG {
        if f.sub == 491 {
            // JSONSchemaPropsOrArray: unwrap protobuf field 1 (schema) or repeated field 2 (jSONSchemas) into K8s JSON.
            var sp: i64 = 0;
            var has_schema = false;
            var s_st: i64 = 0; var s_ln: i64 = 0;
            var has_arr = false;
            while sp < sub_buf.len {
                let stg, swt, snx, sok = krun_cri::pb_read_tag(sub_buf, sp, sub_buf.len);
                if !sok { return np, false; }
                if stg == 1 && swt == krun_cri::PB_WIRE_BYTES {
                    let a_st, a_ln, a_np, a_ok = krun_cri::pb_read_bytes_range(sub_buf, snx, sub_buf.len);
                    if !a_ok { return np, false; }
                    has_schema = true; s_st = a_st; s_ln = a_ln; sp = a_np;
                } else if stg == 2 && swt == krun_cri::PB_WIRE_BYTES {
                    let _, _, a_np, a_ok = krun_cri::pb_read_bytes_range(sub_buf, snx, sub_buf.len);
                    if !a_ok { return np, false; }
                    has_arr = true; sp = a_np;
                } else {
                    let a_np, a_ok = krun_cri::pb_skip_field(sub_buf, snx, sub_buf.len, swt, 1);
                    if !a_ok { return np, false; }
                    sp = a_np;
                }
            }
            if has_schema {
                out.push('{');
                var inner_first = true;
                if !decode_msg_fields(sub_buf[s_st..s_st+s_ln], 467, out, inner_first, depth + 1) { return np, false; }
                out.push('}');
                return np, true;
            }
            if has_arr {
                out.push('[');
                var af = true;
                var sp2: i64 = 0;
                while sp2 < sub_buf.len {
                    let stg, swt, snx, sok = krun_cri::pb_read_tag(sub_buf, sp2, sub_buf.len);
                    if !sok { return np, false; }
                    if stg == 2 && swt == krun_cri::PB_WIRE_BYTES {
                        let a_st, a_ln, a_np, a_ok = krun_cri::pb_read_bytes_range(sub_buf, snx, sub_buf.len);
                        if !a_ok { return np, false; }
                        if !af { out.push(','); }
                        af = false;
                        out.push('{');
                        var inner_first = true;
                        if !decode_msg_fields(sub_buf[a_st..a_st+a_ln], 467, out, inner_first, depth + 1) { return np, false; }
                        out.push('}');
                        sp2 = a_np;
                    } else {
                        let a_np, a_ok = krun_cri::pb_skip_field(sub_buf, snx, sub_buf.len, swt, 1);
                        if !a_ok { return np, false; }
                        sp2 = a_np;
                    }
                }
                out.push(']');
                return np, true;
            }
            out.append("{}");
            return np, true;
        }
        if f.sub == 492 {
            // JSONSchemaPropsOrBool: unwrap protobuf field 2 (schema) or field 1 (allows bool) into K8s JSON.
            var sp: i64 = 0;
            var has_schema = false;
            var s_st: i64 = 0; var s_ln: i64 = 0;
            var allows_v = false;
            while sp < sub_buf.len {
                let stg, swt, snx, sok = krun_cri::pb_read_tag(sub_buf, sp, sub_buf.len);
                if !sok { return np, false; }
                if stg == 1 && swt == krun_cri::PB_WIRE_VARINT {
                    let av, a_np, a_ok = read_varint_u64(sub_buf, snx, sub_buf.len);
                    if !a_ok { return np, false; }
                    allows_v = av != 0; sp = a_np;
                } else if stg == 2 && swt == krun_cri::PB_WIRE_BYTES {
                    let a_st, a_ln, a_np, a_ok = krun_cri::pb_read_bytes_range(sub_buf, snx, sub_buf.len);
                    if !a_ok { return np, false; }
                    has_schema = true; s_st = a_st; s_ln = a_ln; sp = a_np;
                } else {
                    let a_np, a_ok = krun_cri::pb_skip_field(sub_buf, snx, sub_buf.len, swt, 1);
                    if !a_ok { return np, false; }
                    sp = a_np;
                }
            }
            if has_schema {
                out.push('{');
                var inner_first = true;
                if !decode_msg_fields(sub_buf[s_st..s_st+s_ln], 467, out, inner_first, depth + 1) { return np, false; }
                out.push('}');
                return np, true;
            }
            out.append(if allows_v { "true" } else { "false" });
            return np, true;
        }
        out.push('{');
        var inner_first = true;
        if !decode_msg_fields(sub_buf, f.sub, out, inner_first, depth + 1) { return np, false; }
        out.push('}');
        return np, true;
    }
    return np, false;
}

fn pb_part_span(buf: const u8[:], wanted: u32) -> i64, i64, bool {
    var p: i64 = 0;
    var found = false;
    var r_st: i64 = 0;
    var r_ln: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return 0, 0, false; }
        if tag == wanted {
            if found || wt != krun_cri::PB_WIRE_BYTES { return 0, 0, false; }
            let st, ln, end, good = krun_cri::pb_read_bytes_range(buf, next, buf.len);
            if !good { return 0, 0, false; }
            r_st = st; r_ln = ln; found = true; p = end;
        } else {
            let end, good = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !good { return 0, 0, false; }
            p = end;
        }
    }
    return r_st, r_ln, true;
}

recursive fn decode_map_entry(entry: const u8[:], f: const FieldDef&, out: u8[>..]&, first: bool&, depth: i32) -> bool {
    let kst, kln, kok = pb_part_span(entry, 1);
    let vst, vln, vok = pb_part_span(entry, 2);
    if !kok || !vok { return false; }
    if !first { out.push(','); }
    first = false;
    json::format_string(out, entry[kst..kst+kln]);
    out.push(':');
    let vslice = entry[vst..vst+vln];
    if f.kind == K_MAP_SS {
        json::format_string(out, vslice);
        return true;
    }
    if f.kind == K_MAP_SB {
        {
            var b64: u8[>..] = [];
            base64::encode(b64, vslice);
            json::format_string(out, b64[..]);
        }
        return true;
    }
    if f.kind == K_MAP_SQ {
        return decode_quantity(vslice, out);
    }
    if f.kind == K_MAP_SM {
        out.push('{');
        var inner_first = true;
        if !decode_msg_fields(vslice, f.sub, out, inner_first, depth + 1) { return false; }
        out.push('}');
        return true;
    }
    if f.kind == K_MAP_ST {
        return decode_time(vslice, out, false);
    }
    return false;
}

fn is_map_kind(k: i32) -> bool {
    return k == K_MAP_SS || k == K_MAP_SB || k == K_MAP_SQ || k == K_MAP_SM || k == K_MAP_ST;
}

fn pod_spec_field(name: const u8[:]) -> bool {
    let spec = lookup_field(root_msg_id("v1", "Pod"), 2);
    if spec.kind != K_MSG || spec.sub <= 0 { return false; }
    var i = MSG_START[spec.sub];
    while i < MSG_END[spec.sub] {
        if FIELD_ROWS[i].name == name { return true; }
        i += 1;
    }
    return false;
}

fn tag_seen(seen: const u32[:], cnt: i64, t: u32) -> bool {
    for i in cnt { if seen[i] == t { return true; } }
    return false;
}

recursive fn decode_msg_fields(buf: const u8[:], mid: i32, out: u8[>..]&, first: bool&, depth: i32) -> bool {
    if depth > 24 { return false; }
    var seen_fields: u32[64] = [0; 64];
    var seen_cnt: i64 = 0;
    var p: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return false; }
        let f = lookup_field(mid, tag);
        if f.kind == K_NONE {
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return false; }
            p = np;
            continue;
        }
        if !f.rep && !is_map_kind(f.kind) {
            if seen_cnt >= 64 || tag_seen(seen_fields[..], seen_cnt, tag) { return false; }
            seen_fields[seen_cnt] = tag;
            seen_cnt += 1;
        }
        if f.kind == K_INLINE {
            if wt != krun_cri::PB_WIRE_BYTES { return false; }
            let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, next, buf.len);
            if !bok { return false; }
            if !decode_msg_fields(buf[st..st+ln], f.sub, out, first, depth + 1) { return false; }
            p = np;
            continue;
        }
        if f.rep || is_map_kind(f.kind) {
            if tag_seen(seen_fields[..], seen_cnt, tag) {
                let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
                if !sok { return false; }
                p = np;
                continue;
            }
            if seen_cnt >= 64 { return false; }
            seen_fields[seen_cnt] = tag; seen_cnt += 1;
            if !first { out.push(','); }
            first = false;
            json::format_string(out, f.name);
            out.push(':');
            if is_map_kind(f.kind) {
                out.push('{');
                var mfirst = true;
                var q = p;
                while q < buf.len {
                    let qt, qwt, qn, qok = krun_cri::pb_read_tag(buf, q, buf.len);
                    if !qok { return false; }
                    if qt == tag {
                        if qwt != krun_cri::PB_WIRE_BYTES { return false; }
                        let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, qn, buf.len);
                        if !bok { return false; }
                        if !decode_map_entry(buf[st..st+ln], f, out, mfirst, depth) { return false; }
                        q = np;
                    } else {
                        let np, sok = krun_cri::pb_skip_field(buf, qn, buf.len, qwt, 1);
                        if !sok { return false; }
                        q = np;
                    }
                }
                out.push('}');
            } else {
                out.push('[');
                var afirst = true;
                var q = p;
                while q < buf.len {
                    let qt, qwt, qn, qok = krun_cri::pb_read_tag(buf, q, buf.len);
                    if !qok { return false; }
                    if qt == tag {
                        // Support packed repeated varints as well as unpacked
                        if (f.kind == K_INT || f.kind == K_UINT || f.kind == K_SINT || f.kind == K_BOOL) && qwt == krun_cri::PB_WIRE_BYTES {
                            let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, qn, buf.len);
                            if !bok { return false; }
                            var pp = st;
                            let pend = st + ln;
                            while pp < pend {
                                if !afirst { out.push(','); }
                                afirst = false;
                                let npp, dok = decode_single_val(buf, pp, krun_cri::PB_WIRE_VARINT, f, out, depth);
                                if !dok { return false; }
                                pp = npp;
                            }
                            q = np;
                        } else {
                            if !afirst { out.push(','); }
                            afirst = false;
                            let np, dok = decode_single_val(buf, qn, qwt, f, out, depth);
                            if !dok { return false; }
                            q = np;
                        }
                    } else {
                        let np, sok = krun_cri::pb_skip_field(buf, qn, buf.len, qwt, 1);
                        if !sok { return false; }
                        q = np;
                    }
                }
                out.push(']');
            }
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return false; }
            p = np;
            continue;
        }
        // Single scalar or nested message field: skip Go omitempty zero-values (matching encoding/json)
        if f.omit {
            if f.kind == K_STR && wt == krun_cri::PB_WIRE_BYTES {
                let _, ln, np, bok = krun_cri::pb_read_bytes_range(buf, next, buf.len);
                if !bok { return false; }
                if ln == 0 { p = np; continue; }
            } else if (f.kind == K_INT || f.kind == K_UINT || f.kind == K_SINT || f.kind == K_BOOL) && wt == krun_cri::PB_WIRE_VARINT {
                let v, np, vok = read_varint_u64(buf, next, buf.len);
                if !vok { return false; }
                if v == 0 { p = np; continue; }
            } else if f.kind == K_TIME && wt == krun_cri::PB_WIRE_BYTES {
                let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, next, buf.len);
                if !bok { return false; }
                if ln == 0 { p = np; continue; }
                var tsecs: u64 = 0;
                var tp = st;
                let tend = st + ln;
                while tp < tend {
                    let tt, twt, tn, tok = krun_cri::pb_read_tag(buf, tp, tend);
                    if !tok { return false; }
                    if tt == 1 && twt == krun_cri::PB_WIRE_VARINT {
                        let tv, tnp, tvok = read_varint_u64(buf, tn, tend);
                        if !tvok { return false; }
                        tsecs = tv; tp = tnp;
                    } else {
                        let tnp, tsok = krun_cri::pb_skip_field(buf, tn, tend, twt, 1);
                        if !tsok { return false; }
                        tp = tnp;
                    }
                }
                if tsecs == 0 { p = np; continue; }
            }
        }
        if !first { out.push(','); }
        first = false;
        json::format_string(out, f.name);
        out.push(':');
        let np, dok = decode_single_val(buf, next, wt, f, out, depth);
        if !dok { return false; }
        p = np;
    }
    return true;
}

fn is_k8s_protobuf(body: const u8[:]) -> bool {
    return body.len >= 4 && body[0] == 'k' && body[1] == '8' && body[2] == 's' && body[3] == 0;
}

// Decode a "k8s\0" runtime.Unknown envelope into canonical Kubernetes JSON.
// Returns (true, apiVersion, kind) on success, false if unknown/malformed.
fn transcode_envelope(raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if !is_k8s_protobuf(raw) { return false; }
    var header: u8[>..] = [];
    var payload: u8[>..] = [];
    if !api_write::pb_part(raw[4..], 1, header) || !api_write::pb_part(raw[4..], 2, payload) {
        return false;
    }
    var api_ver: u8[>..] = [];
    var kind: u8[>..] = [];
    if !api_write::pb_part(header[..], 1, api_ver) || !api_write::pb_part(header[..], 2, kind) {
        return false;
    }
    if kind.len == 0 { return false; }
    let mid = root_msg_id(api_ver[..], kind[..]);
    if mid == 0 { return false; }
    out.push('{');
    var first = true;
    if api_ver.len > 0 {
        out.append("\"apiVersion\":");
        json::format_string(out, api_ver[..]);
        first = false;
    }
    if !first { out.push(','); }
    out.append("\"kind\":");
    json::format_string(out, kind[..]);
    first = false;
    if !decode_msg_fields(payload[..], mid, out, first, 0) {
        out.clear();
        return false;
    }
    out.push('}');
    return true;
}

