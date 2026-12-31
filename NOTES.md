# Argo http2-only 协议对照清单

参考：sagernet/sing-cloudflared（Go，/tmp/sing-cloudflared）+ capnp 官方 rpc.capnp +
capnp-rpc 0.19 生成代码核对偏移。2026-12-31。

## 总流程（http2 路径）

1. **边缘发现**：DNS SRV 查询 `_v2-origintunneld._tcp.argotunnel.com`
   （region 非空时 `_ <region>-v2-origintunneld._tcp.argotunnel.com`）。
   SRV target 再解析 A/AAAA，端口用 SRV port（通常 7844）。每条 SRV 记录 = 一个 region，
   HA 连接分散到不同 region。系统 DNS 失败时 sing 回退 DoT（1.1.1.1:853，SNI cloudflare-dns.com）。
   PoC：手写 UDP DNS SRV 查询（默认问 1.1.1.1:53，可 --edge ip:port 跳过）。
2. **TCP + TLS 到边缘**：SNI `h2.cftunnel.com`，证书由 **Cloudflare Origin CA 私有根**签发
   （公开根验不过），必须内嵌 sing-cloudflared 的 `cloudflare_ca.pem`（3 张：Origin SSL ECC CA、
   Origin SSL CA、origin-pull）。PoC 已转 DER 放 `assets/ca{0,1,2}.der`。
   Go 侧 NextProtos 为空（不发 ALPN）、CurvePreferences 只 P256（postquantum 特性时换 X25519MLKEM768）。
   PoC：rustls 发 ALPN `h2`（边缘不选也继续），曲线默认。**差异待真机验证。**
3. **角色反转**：连上后我们是 **HTTP/2 server**，边缘是 client，主动开 stream 下发请求。
   sing 用 x/net/http2.Server，MaxConcurrentStreams=2^32-1，ReadIdle/PingTimeout 15s。
4. **控制流**：边缘开一条 stream，header `Cf-Cloudflared-Proxy-Connection-Upgrade: control-stream`。
   我们先回 `:status 200` 并 flush，然后在这条 stream 的 body（双向）上跑 capnp RPC：
   我们发 Bootstrap + Call(registerConnection)，边缘回 Return。注册成功后控制流保持打开
   （sing 一直等 ctx 取消）；断开/注销时发 Call(unregisterConnection)。
5. **数据流**：边缘为每个入站请求开新 stream，按 header 分流：
   - `Cf-Cloudflared-Proxy-Connection-Upgrade: websocket` → WS 请求
   - `Cf-Cloudflared-Proxy-Src: <...>` 非空 → TCP（目标在 :authority/host）
   - `...-Upgrade: update-configuration` → 远程配置下发（JSON body {version, config}，
     回 {lastAppliedVersion, err}）
   - 其他 → 普通 HTTP，目标 URL 由 scheme/host/path 拼
   请求 method/host/全部 header 以 metadata 形式交给上层；body 即 stream data。
6. **响应**：回源响应头不能直接放 h2 header，要序列化进
   `Cf-Cloudflared-Response-Headers`（`base64raw(name):base64raw(value)` 以 `;` 连接，
   RawStdEncoding 无填充），另加 `Cf-Cloudflared-Response-Meta: {"src":"origin"}`；
   失败回 502 + meta `{"src":"cloudflared"}`（限流时加 `"flow_rate_limited":true`）。
   WS 的 101 要映射成 200；`sec-websocket-accept/connection/upgrade` 保留在序列化头里，
   `cf-int-/cf-cloudflared-/cf-proxy-` 前缀的控制头剔除。content-length 例外可直放。
   这套就是 features 里的 `serialized_headers`。

## Token

tunnel token = base64(StdEncoding) 的 JSON：`{"a":accountTag,"s":base64(tunnelSecret),"t":tunnelUUID,"e":endpoint?}`。
Go `[]byte` JSON 即 base64 标准编码。PoC 手写解析（无 serde）。

## capnp RPC（控制流）

标准 capnp RPC 两方协议，消息 = segment table + 单 segment（我们只发单 segment；
读端支持多 segment 拼接读取 root 所在 segment 的常规布局，PoC 读端按 segment 数组寻址）。
判别值 = union 成员按字段序号排序后的下标（Message 全字段在 union 内，故等于序号）。

结构布局（data words / ptrs，偏移已用 capnp-rpc 生成代码核对）：

| 结构 | data | ptr | 字段 |
|---|---|---|---|
| Message | 1w | 1 | disc u16@0：call=2 return=3 finish=4 bootstrap=8；ptr0=成员 |
| Bootstrap | 1w | 1 | questionId u32@0 |
| Call | 3w | 3 | questionId u32@0；interfaceId u64@1；methodId u16@2；sendResultsTo disc u16@3（caller=0）；bool bits128-130；target ptr0；params ptr1；thirdParty ptr2 |
| MessageTarget | 1w | 1 | disc u16@2（importedCap=0 promisedAnswer=1）；importedCap u32@0；promisedAnswer ptr0 |
| PromisedAnswer | 1w | 1 | questionId u32@0；transform ptr0（空=null） |
| Payload | 0 | 2 | content ptr0；capTable ptr1（空=null） |
| Return | 2w | 1 | answerId u32@0；releaseParamCaps bit32（默认 true，存反码）；noFinishNeeded bit33；union disc u16@3（results=0 exception=1 canceled=2）；results/exception ptr0；takeFromOtherQuestion u32@2 |
| Finish | 1w | 0 | questionId u32@0；releaseResultCaps bit32 默认 true；requireEarlyCancellationWorkaround bit33 默认 true |
| Exception | 1w | 2 | reason ptr0；type u16@2 |

注册时序：发 Bootstrap(questionId=0)，紧接着发 Call(questionId=1,
target=promisedAnswer{questionId:0}, interfaceId=0xf71695ec7fe85497 RegistrationServer,
methodId=0 registerConnection, params.content=Params)。边缘回 Return(answerId=1,
results.content=Results{result ptr0: ConnectionResponse})。之后发 Finish(questionId=1)。
注销：Call(questionId=2, target 同上, methodId=1 unregisterConnection, params 空 struct)。

tunnelrpc 结构（偏移用 tunnelrpc.capnp.go 核对）：

| 结构 | data | ptr | 字段 |
|---|---|---|---|
| registerConnection Params | 8B | 3 | connIndex u8@0；auth ptr0；tunnelId ptr1(Data 16B)；options ptr2 |
| TunnelAuth | 0 | 2 | accountTag ptr0(Text)；tunnelSecret ptr1(Data) |
| ConnectionOptions | 8B | 2 | replaceExisting bit0；compressionQuality u8@1；numPreviousAttempts u8@2；client ptr0；originLocalIp ptr1(Data，IP 字节) |
| ClientInfo | 0 | 4 | clientId ptr0(Data,UUID 16B)；features ptr1(List Text)；version ptr2；arch ptr3（"linux_amd64" 式） |
| ConnectionResponse | 8B | 1 | union disc u16@0（error=0 connectionDetails=1）；ptr0 |
| ConnectionError | 16B | 1 | retryAfter i64@0(ns)；shouldRetry bit64；cause ptr0(Text) |
| ConnectionDetails | 8B | 2 | tunnelIsRemotelyManaged bit0；uuid ptr0(Data)；locationName ptr1(Text，机场码) |

错误语义：cause 以 `Unauthorized: ` 开头 = 鉴权失败；`EDUPCONN` = 该边缘已有同 connIndex 连接
（换边缘重试）；shouldRetry + retryAfter 控制退避。sing 要求 tunnelIsRemotelyManaged=true
（token 隧道即远程管理），否则报错。RPC 超时 5s（sing）。

features：sing 发 `serialized_headers, support_datagram_v2, support_quic_eof, allow_remote_config`
（v3 再加 support_datagram_v3_2），http2 也照发。PoC 只声明自己真支持的
`serialized_headers, allow_remote_config`——**与 sing 的差异，待真机验证边缘是否介意。**

## WS 数据面细节

边缘把 WS 升级请求以普通 h2 stream 下发（Upgrade 头被换成
`Cf-Cloudflared-Proxy-Connection-Upgrade: websocket`，其余头含 sec-websocket-key 原样保留）。
回源拿到 101 后：状态映射 200，响应头（含 sec-websocket-accept）序列化进
Cf-Cloudflared-Response-Headers，之后 stream body 即 WS 帧字节流双向透传
（sing 在 origin 侧用 ws 帧封装/解封；若本地服务本身就是 WS server，透传即可）。
已知坑：http2 模式下 WS Upgrade 头偶发丢失（cloudflared issue #1652）。

## PoC 范围与未验证项

已实现：token 解析、SRV 发现、TLS+h2 server、控制流注册 RPC（手写 capnp 最小子集）、
入站 HTTP/WS 请求转发到本地 TCP 端口（回源 HTTP/1.1）或回显、配置下发应答、注销。
未做：HA 多连接、重连退避、TCP/UDP(datagram) 数据面、远程配置真正应用、graceful drain。
**未做真机验证**：需要 lee 的 tunnel token + 一个绑了 hostname 的远程管理隧道，
在能直连边缘 7844 的机器上跑（VM 出口走代理，TCP 直连边缘大概率不通，需在 VPS 上测）。

## 真机验证 2026-12-31
- 隧道 hk01-rust-poc（chaox7061 账号），hk01-argo.xlanlc.eu.cc -> localhost:18081（dual WS），hk01 OpenRC 自启，RSS ~2.8MB，registered hkg09
- 首测不通：WS 流到达、origin 101，但客户端不通。修复：转发时补 Connection/Upgrade 头；隧道吞 ?ed=2048 查询串，检测到 sec-websocket-protocol 时补回 ed=2048。修复后 lee 实测通。
- token 存 hk01 /etc/argo-rust-poc.env (600)，勿入记忆/聊天复述。
