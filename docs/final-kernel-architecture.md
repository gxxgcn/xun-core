# 最终推荐架构图

这份文档定义 `xun-core` 当前推荐的目标架构，用于指导后续内核收敛、性能优化、调试设计和模块拆分。

本文档不复述历史实现，也不作为旧 spec 的补充说明。它的作用是给工程团队一个稳定边界：新能力应该落在哪一层、为什么这样分层、未来如何演进。

## 目标

推荐架构聚焦三层主结构：

- `Control Plane`
- `Runtime Substrate`
- `Protocol Executors + Profiles`

这套形态的核心目标是同时满足四件事：

- 会话、路由、观测、调试保持统一，避免系统碎片化。
- 协议热路径保留独立优化空间，避免统一抽象拖慢所有协议。
- 运行时资源共享复用，避免每种协议重复造轮子。
- 未来可以在不侵入热路径的前提下接入调试、参数注册和调优控制。

## Overall Architecture

```mermaid
flowchart TB
    subgraph APP["App Adapters"]
        SOCKS["SOCKS Adapter"]
        DNS["DNS Adapter"]
        PACKET["Packet/TUN Adapter"]
        HTTP["Metrics/Status Adapter"]
    end

    subgraph CP["Control Plane"]
        SESSION["Session Lifecycle"]
        ROUTE["Route / Policy"]
        PARAMS["Parameter Registry"]
        OBS["Observability / Debug Hooks"]
        PROFILESEL["Profile Selection"]
    end

    subgraph RT["Runtime Substrate"]
        BUFFER["Buffer Pool"]
        CONN["Socket / Connection Reuse"]
        TLS["TLS / Shared Clients"]
        CACHE["DNS / Metadata Cache"]
        TASKS["Task Orchestration"]
    end

    subgraph EXEC["Protocol Executors"]
        DIRECT["Direct Executor"]
        SS["Shadowsocks Executor"]
        TROJAN["Trojan Executor"]
        DNSUDP["DNS UDP Executor"]
        DNSTCP["DNS TCP Executor"]
        DNSDOT["DNS DoT Executor"]
        DNSDOH["DNS DoH Executor"]
    end

    subgraph PROFILES["Profiles"]
        LAT["Latency Profile"]
        STREAM["Streaming Profile"]
        THR["Throughput Profile"]
    end

    APP --> CP
    CP --> RT
    CP --> EXEC
    PROFILES --> CP
    EXEC --> RT
    RT --> EXEC
    EXEC --> OBS
```

## Layer Responsibilities

### Control Plane

`Control Plane` 是统一控制面，负责全局一致性，不直接承载协议热路径。

统一负责的能力：

- `session` 生命周期
- `route / policy` 决策
- `config normalization`
- `parameter registry`
- `profile` 选择
- `observability / debug hooks`
- `metrics/debug event schema`
- `session metadata`
- `route labels`

这层的产物应该是：

- 明确的会话上下文
- 明确的路由结果
- 明确的调优参数视图
- 明确的可观测事件

这层不应该直接承载：

- 协议握手细节
- 每协议独立的连接复用细节
- 特定协议的 UDP/TCP 转发热路径

### Runtime Substrate

`Runtime Substrate` 是共享运行时底座，负责所有协议都需要但不应重复实现的基础能力。

统一负责的能力：

- `buffer pool`
- `socket / connection reuse`
- `TLS/shared clients`
- `cache`
- `task orchestration`

这层的目标不是“替代协议执行器”，而是为执行器提供稳定、可复用的资源和工具。

例如：

- DNS client 和 resolver 复用
- TLS 配置缓存
- 连接池或轻量连接复用
- buffer 生命周期管理
- 超时、重试、并发限制等公共运行时能力

### Protocol Executors

`Protocol Executor` 是协议执行面，是性能优化的主战场。

每个执行器单独负责：

- `connect path`
- `relay path`
- `UDP/TCP/DNS` 特定热路径
- `protocol-specific tuning hooks`
- 协议特有的握手、复用和异常处理

推荐的执行器边界：

- `Direct Executor`
- `Shadowsocks Executor`
- `Trojan Executor`
- `DNS UDP Executor`
- `DNS TCP Executor`
- `DNS DoT Executor`
- `DNS DoH Executor`

执行器必须遵守统一的控制面输入输出，但内部不要求共享完全一致的数据面实现。

### Profiles

`Profile` 是场景化调优层，不承载协议逻辑，只负责参数模板和偏好。

推荐的首批 profile：

- `Latency Profile`
- `Streaming Profile`
- `Throughput Profile`

`Profile` 的职责是：

- 为控制面提供参数偏好
- 影响执行器面对的“有效参数”
- 按 workload 选择更合适的资源使用方式

`Profile` 不应该做的事：

- 直接替代协议执行器
- 直接实现连接/转发逻辑
- 绕过控制面直接写热路径策略

## Core Data Flow

### 请求处理路径图

```mermaid
flowchart LR
    IN["Ingress Adapter"]
    META["Session Metadata Build"]
    ROUTE["Route Resolve"]
    EXECSEL["Executor Select"]
    EFFECTIVE["Effective Parameters"]
    EXEC["Protocol Executor"]
    RT["Runtime Resource Use"]
    OUT["Egress / Upstream"]
    OBS["Metrics / Debug Emit"]

    IN --> META
    META --> ROUTE
    ROUTE --> EXECSEL
    EXECSEL --> EFFECTIVE
    EFFECTIVE --> EXEC
    EXEC --> RT
    RT --> OUT
    EXEC --> OBS
    ROUTE --> OBS
```

处理顺序应保持稳定：

1. `Ingress Adapter` 接收请求
2. `Control Plane` 建立会话上下文和元数据
3. 路由与策略决定使用哪个 executor
4. profile 与运行时覆盖层合成有效参数
5. executor 使用 `Runtime Substrate` 提供的共享资源执行业务
6. 观测与调试事件按统一 schema 输出

## Protocol Executor Boundaries

协议执行器的设计原则是“统一控制，分治执行”。

统一部分：

- 输入会话模型
- 路由标签
- 调试事件接口
- 参数模型
- 运行时资源访问接口

拆分部分：

- `protocol handshake`
- `connection reuse policy`
- `DNS transport behavior`
- `UDP/TCP hot path`
- `profile-specific parameter application`

原因很直接：

- `SS`、`Trojan`、`DoH`、`DoT` 的瓶颈模型不同
- 不同协议需要保留独立优化手段
- 把所有协议压成一个统一热路径，最终会让所有协议一起退化

## Profile and Parameter Application

### 参数生效路径图

```mermaid
flowchart LR
    STATIC["Static Config"]
    NORMALIZED["Normalized Config"]
    PROFILE["Selected Profile"]
    OVERRIDE["Runtime Overrides"]
    EFFECTIVE["Effective Parameters"]
    EXECUTOR["Protocol Executor"]

    STATIC --> NORMALIZED
    NORMALIZED --> EFFECTIVE
    PROFILE --> EFFECTIVE
    OVERRIDE --> EFFECTIVE
    EFFECTIVE --> EXECUTOR
```

推荐的参数生效顺序：

1. 静态配置定义基础行为
2. `Normalized Config` 负责类型化和校验
3. `Profile` 提供场景化偏好
4. `Runtime Overrides` 提供短期覆盖
5. executor 只消费“最终有效参数”

这样做的好处是：

- 参数来源清晰
- 可调优能力可以逐步增加
- 不会把 profile 或覆盖层直接耦合进协议热路径

## Why This Shape

### 为什么控制面统一

因为会话、路由、观测、调试、参数注册如果分散到各协议内部，系统会快速变成多个小内核，调试与演进成本都会失控。

### 为什么执行面按协议分治

因为不同协议的握手方式、连接模型、UDP/TCP 路径和性能瓶颈都不同。统一执行路径会让最差协议路径拖慢其他协议。

### 为什么 profile 不应替代协议驱动

因为 `Profile` 只是参数模板，不是协议实现。它应该影响“怎么调”，不能承担“怎么跑”的职责。

## Performance Intent

这份架构不是为了概念上的整洁，而是为了给性能目标留出正确的优化空间。

### DNS 低延迟

应主要依赖：

- resolver/client 复用
- transport 分治
- DNS cache
- 按协议选择更合适的执行器

而不是靠统一大逻辑中塞越来越多分支。

### 视频 / 流媒体吞吐

应主要依赖：

- 协议专属的 UDP/TCP 热路径优化
- 连接与 socket 复用
- buffer 生命周期控制
- `Streaming Profile`

### 不同协议的优化空间

- `Direct` 侧重最短数据路径和最少额外开销
- `SS` 侧重数据面热路径和 UDP relay
- `Trojan` 侧重 TLS 建连与连接复用
- `DNS-*` 侧重 transport 特化和 client/resolver 复用

## Debug / AI Ready Hooks

当前推荐架构必须天然预留以下挂载点：

- 统一的 debug event schema
- 统一的 session snapshot 输出
- 统一的 parameter registry
- 统一的 profile / override 生效路径

这些挂载点的作用是让未来的调试和调优系统依赖控制面与观测层，而不是直接侵入协议热路径。

后续如果引入 AI 调参，也应该消费这些钩子产出的证据与参数模型，而不是直接操纵 executor 的内部实现。

## Not Recommended

### 全统一大内核

问题在于统一过头。协议共享一套热路径，最终会让抽象泄漏、性能劣化、维护困难一起出现。

### 完全按协议分裂成多个小内核

问题在于系统一致性丢失。会话、观测、调试、参数管理会碎片化，后续很难做统一调优和问题分析。

### Actor / Event-Bus-First 重架构

它在某些场景下很强，但对当前阶段来说过重。它会增加调试复杂度和调度开销，并且会把现在最需要解决的协议热路径问题延后。

## Migration Order

推荐演进顺序如下：

1. 先收拢 `Control Plane`
   - 把 session、route、观测、调试接口统一
2. 再抽 `Runtime Substrate`
   - 把 buffer、TLS、缓存、连接复用等共享能力沉到底层
3. 再拆 `Protocol Executors`
   - 按协议类型明确执行面边界
4. 最后加 `Profiles / Tuning Registry`
   - 在稳定骨架之上增加场景化调优层

推荐顺序的理由是：

- 先统一控制面，避免后续拆 executor 时状态模型继续漂移
- 再抽共享运行时，避免每个协议各自实现 TLS/cache/池化
- 最后再做调优层，避免 profile 提前和具体实现耦死

## Acceptance

如果这份文档被正确使用，工程师应该只靠它就能回答：

- 一个新功能应该落在哪一层
- 一个性能问题应该先看控制面、运行时还是协议执行器
- 一个调优参数应该属于 profile、registry 还是 executor 内部实现
- 一个调试能力应该挂在哪个统一接口上

本文档中的术语应保持固定：

- `Control Plane`
- `Runtime Substrate`
- `Protocol Executor`
- `Profile`
