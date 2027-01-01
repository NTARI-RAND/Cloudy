> 社区翻译（草稿）——NTARI 政策 P2-002《全球多语言广播》。来源：CONFORMANCE.md（英文原文，2026-12-31 快照）。本文为机器辅助的社区翻译草稿，依照 P2-002 §3.1 待区域维护者审校。根据 §2.2，核心技术规范仍以英文为准。
>
> 如发现译文有误，欢迎 fork 仓库并提交 Pull Request
> 来改进翻译：<https://github.com/NTARI-RAND/Cloudy>。翻译修正与代码贡献同样宝贵，我们诚挚欢迎。

> 英文原文具有规范效力。本译文仅供阅读，不作解释之用：凡与 `CONFORMANCE.md` 存在分歧之处，以英文为准。规范性关键词（MUST、MUST NOT、SHOULD、SHOULD NOT、MAY）、字段名、标签与标识符均保留英文，因为它们构成符合性契约。

# 符合性——双面架构（Janus-Facing Architecture）

本仓库以该架构自身的术语所作的自我描述，依照架构的顺序规则，在任何产品特定内容**之前**陈述。每一项符合性主张都绑定到执行它的机制与检查，否则即被标注为暂代或桩。未经绑定的文字只是营销。

该架构即**双面架构（JFA）**——NTARI 的统一架构文档，是本项目 AGPL-3.0 共有物之下的自由文档。

## 角色声明

Cloudy 是 JFA 基质的一个**前端**——面向成员的应用——也是基质协调协议刻意不加定义的**成员经济层**的所在：按运营者划分的对话记录、声誉约定，以及成员发行的信用。成员存在于此，且仅存在于此；本仓库之下的协调线路不知晓任何个人。Cloudy 是一个独立、可分叉的产品：它使用已发布的协议通信，任何符合规范的协调者都可以为它提供服务。

| 本仓库术语 | 架构角色 |
|---|---|
| `internal/record` | **按运营者划分的对话账本**——仅可追加、经对话密封、经见证 |
| `internal/covenant` | **评估量表**的实现（作为约定的成员声誉） |
| `internal/economy` | **成员发行的信用**（成员经济） |
| `internal/coord` | 对基质**协调协议**的使用 |
| `internal/enroll` | 向协调者进行的**前端即运营者登记**（申请 → 密钥 → 验证 → 符合性 → 激活） |
| Member（成员） | 一个人，以平台为范围；PII 保留在成员本地且可擦除 |

## 不变式及其绑定——以 `main` 为准

各项状态依照架构的诚实规则陈述。超出本表的已构建成员层工作存在于开放的 PR 堆栈中，并会在合入时更新本表。

| 不变式（架构） | 在 main 上的状态 | 机制 / 检查 |
|---|---|---|
| 记录**仅可追加**；更正是新的条目 | **Built**（已构建） | `internal/record`：Store/Log 只暴露 Append——update 与 delete 是不存在的动词；包文档陈述了结构性规则；测试 |
| 记录**经对话密封**——记录的是两名成员所商定的内容，而非一方所断言的内容 | **Built**（已构建） | 基于规范字节的双重密封验证；自我对话在构造时即被拒绝 |
| **共有物中无 PII**；叙述保留在成员本地且可擦除 | **Built**（已构建） | 共有物类型只携带哈希值、密钥与时刻；可擦除内容存放在一个类型上不相交的成员本地存储中 |
| 具有结构独立性的**见证**；单见证者部署是带标注的暂代 | **Built (stand-in)**（已构建，暂代） | 见证者会签，并进行两两独立性验证；StandIn 标签是计算得出的，而非断言的 |
| 约定：**绝不取平均**；完整分布；对称；只把关“是否”，绝不把关“多少” | **Built, except the trust gate**（已构建，信任把关除外） | `internal/covenant`：每种关系保留完整分布，绝不取平均（`TestInvariant_L8_NoScalarAggregation`）；No Trust 要求附带一个说明理由的评论哈希值；答复只作标注，绝不擦除（`TestAnswersCloseTheSymmetryBreach`）。“绝不把关‘多少’”这一点成立：信用上限绝不由信誉推导（`TestInvariant_L9_OperatorSetUniformLimit`）。**尚未接入：** “把关‘是否’”——还没有任何支出路径在接纳一笔基于信任的交易之前查询信誉 |
| 经济：余额是**密封记录的确定性函数**；零和；托管（escrow）优先；只可赢取、绝不可购买 | **Built**（已构建） | `internal/economy`：重放可重新推导出每一笔余额（`TestOpenReplaysHistory`、`TestOpenDetectsTamper`）；零和（`TestInvariant_L1_ZeroSumBalance`）；托管优先，一个受治理的开关（`TestPostRejectedInEscrowMode`、`TestModeSwitchIsOneRecord`）；只可赢取、绝不可购买（`TestInvariant_L2_EarnedNeverBought`）；主权单位（`TestInvariant_L3_SovereignUnits`）；一个由运营者设定的上限（`TestInvariant_L9_OperatorSetUniformLimit`） |
| **单一参与者身份**——一名成员，同时是贡献者与消费者 | Design-binding（设计约束） | 任何模式或类型中都不存在生产者/消费者之分；每个成员界面落地时即受其约束 |
| **可分叉性** | Built（已构建） | 以已发布的版本标签使用协调协议；没有任何协调者享有特权 |

## JFA 注册表绑定

绑定 Janus 不变式注册表（NTARI-RAND/Janus 中的 `jfa-conformance-suite.py`）中某个 ID 的测试，命名为 `TestInvariant_<ID>_<Name>`，ID 中的任何 `-` 都写作 `_`（因此 `REC-six-holders` 变为 `TestInvariant_REC_six_holders_…`）。`go test -run TestInvariant_ -v ./...` 会列出每一项绑定及其结果。

| 注册表 ID | 测试 | 在该包现有测试之外新增的内容 |
|---|---|---|
| **REC-witness-minimum**——独立见证者少于两名时，强制打上“非联邦”（unfederated）标签 | `internal/record` `TestInvariant_REC_witness_minimum_UnfederatedLabel` | 该标签是计算得出的：见证者为零名或一名时它保持存在；当“第二名”是运营者、是同一见证者出现两次、是伪造的签名，或是对另一个检查点的会签时，它同样保持存在；只有存在两名经过验证、独立于运营者的见证者时，它才会去除。每一个带有 `countersignatures` 的对外提供的结构体还携带一个 `stand_in` 布尔值，该值由一次 `StandIn(…)` 调用设定，绝不是常量。已命名的例外：中继的 `BundleMsg`，它按设计把计数留给读取方 |
| **COV-adjudicators**——裁断行为可由裁断所涉各方评价 | `internal/consumerapi` `TestInvariant_COV_adjudicators_PartiesRateTheAdjudicator` | 申诉方与被申诉方都可以评价运营者的行为；陌生人、非当事方的交易者、未被提出主张的交换中的一方，以及运营者自身都不可以；该关系只评价裁断者；这些评价形成其自身的分布，绝不并入交易评价；只有运营者可以答复。**残余问题：** 跨平台的那一半（见证者作为裁断者接受评价）有待见证者层的裁断，而后者尚未构建 |
| **COV-operators-adjudicate**——由平台运营者裁断 | `internal/dispute` `TestInvariant_COV_operators_adjudicate_OperatorRulesOnItsPlatform` | 只有平台 Charter 所列裁断者达到阈值人数才能解决一个案件——绝不是一方当事人、双方当事人、一名见证者或一名陌生人；裁决绑定于其所属平台；Registry API 已被固定，且 `StateResolved` 恰好只在一处设定；撤回只属于申诉方一人，且不带任何认定。范围之外，已命名：禁止列入名册的裁断者参与其自身的案件属于 COV-operator-dispute-witnesses（由文书约束），此处不予强制执行 |
| **SUB-no-inbound-requirement**——节点无需开放入向端口或静态地址即可贡献（节点侧；线路在 sohocloud-protocol 中绑定） | `cmd/cloudy-agent` `TestInvariant_SUB_no_inbound_requirement_AgentNeverListens` | 代理或其导入的任何 Cloudy 包中，没有任何文件打开监听套接字或在其上提供服务（Listen*、ListenAndServe*、FileListener、FilePacketConn、某个网络包的 Serve），也没有任何文件以点导入方式导入网络包；代理 → 协调者循环通过参考 HTTP+JSON 线路进行挂牌、心跳、轮询、运行、报告与谢绝，每一次调用都由节点发起。**残余问题：** 真实的 NAT/CGNAT 路径是一项第 2 阶段的多节点测试 |
| **L1**——每次交换使两个余额发生变动，净额合计为零 | `internal/economy` `TestInvariant_L1_ZeroSumBalance` | 共享同一存储的两个账本上的并发付款方；按记录轧差；重放可重现每一笔余额 |
| **L2**——只可赢取、绝不可购买，绝不可兑换为法定货币 | `internal/economy` `TestInvariant_L2_EarnedNeverBought` | 账本 API、记录联合类型以及每一个记录字段都被固定到允许列表上；账本只导入标准库与 canon；模块中不存在任何 buy/redeem/cash-out/payout 动词或路由，也没有任何函数既触及法定货币通道又构建一笔支出；在运行时，托管不持有任何信用，余额只会因一笔由付款方签名的支出而上升 |
| **L3**——主权单位，不作换算 | `internal/economy` `TestInvariant_L3_SovereignUnits` | 一把密钥在每个平台上产生彼此不可关联的账户；为一个平台签名的支出绝不会在另一个平台上入账，也绝不会改指向另一个平台，而存储中若有一笔外来支出，该存储就会拒绝打开；平台身份不存在于任何受治理的字段中；不存在任何换算、汇率、锚定或桥接界面 |
| **L6**——不原地更新，不删除；宽免即标注 | `internal/record` `TestInvariant_L6_AppendOnly`（宽免那一半：`internal/covenant` `TestAnswersCloseTheSymmetryBreach`） | 一次更正会追加条目，并使被更正的条目及所有更早的证明保持完好；直接在存储上进行的原地重写，在与重写之前所取的检查点进行一致性校验时会失败；一次全模块源码扫描在任何仅可追加的类型上都找不到 update 或 delete 动词——这些类型通过名称（Store/Log/Ledger/Book）或“append-only”文档注释加以追踪，并固定 `market.Catalog` 与 `techtree.Tree`，使它们不会脱离范围 |
| **L7**——共有物只保存哈希值、类型、时间戳与引用 | `internal/record` `TestInvariant_L7_CommonsSchema` | 每一个共有物类型都逐字段检查，只接纳字节数组、无符号整数、`time.Time`，以及在一份由 ed25519 密钥与签名组成的显式允许列表中列名的 `[]byte` 字段——不允许 string、map、interface、float 或未列名的 `[]byte`；每一个允许列表中的字段在用备注填充后，与一个通过验证的未填充对照组相比都会验证失败，且绝不会进入日志 |
| **L8**——携带完整分布；任何地方都没有标量分数 | `internal/covenant` `TestInvariant_L8_NoScalarAggregation` | 均值相同而分布形状不同的两名成员仍可区分；一次全模块源码扫描，查找以分数命名或返回浮点数的导出函数、类似分数的 JSON 标签，以及声誉包中的浮点字段 |
| **L9**——一个统一上限，由运营者设定，绝不来自声誉 | `internal/economy` `TestInvariant_L9_OperatorSetUniformLimit` | 策略恰好携带一个上限，不携带任何按账户设置的内容；在变更前后，成员与运营者持有的密钥都触及同一下限；只有 Genesis 管理人的法定人数才能移动它；账本无法导入约定，且任何设定该上限的函数都不读取信誉（已命名的残余问题：在单独的辅助函数中由信誉计算出的上限，不会被这种逐函数扫描发现） |

## 暂代与未决残余问题

- **单见证者 StandIn。** 如今每一个经见证的检查点都只有不到两名独立见证者；记录层以结构方式计算并报告这一标签。实际运行的联邦是该架构的开放问题 2——拱顶石构建。
- **约定的信任把关尚未接入。** 约定与经济已在 main 上构建，并绑定到注册表测试（见上文）。唯一未完成的那一半是约定的“把关‘是否’”：尚无任何支出路径在接纳一笔基于信任的交易之前查询成员的信誉。“绝不把关‘多少’”已得到强制执行；“是否”是一个已命名的缺口，而非一项主张。
- **记录域标签重命名**（产品命名）尚待完成，且必须在**任何持久化存储之前**落地——在持久日志已经存在之后再重新打标签，就等同于重写。
- **已命名的记录残余问题**（隐写下限、时间戳隐蔽信道、见证者失忆、活性缺口）记载于记录包文档中，而不是假装它们不存在。
- **贡献者节点——Executor 接缝已构建；运行时实现待完成。** `internal/contribute` 确定了节点贡献契约（Executor / ServiceExecutor / Registry / NodeContract），并由测试强制执行两项不变式：利用闲置资源的节点只接受可抢占的执行器（所有者绝不被打断），而 Service 工作负载要求固定放置。`cmd/cloudy-agent` 以一个**真实的** Storage 执行器（不透明的密封分片 + `internal/storage` 持有证明）和**占位的** Compute/Service 执行器端到端运行它。**代理 → 协调者循环已构建**（`cmd/cloudy-agent/loop.go`，以 `-coordinator` 运行）：它为节点挂牌、发送心跳、轮询、通过该接缝运行已接受的工作，并对每一项指派恰好报告或谢绝一次，全部以节点的 ed25519 密钥签名（`-node-key`，创建时模式为 0600）；指派会对照协调者的密钥（`-coordinator-key`）进行验证，伪造的指派会被谢绝，绝不运行；选择退出在本地强制执行（SPEC §5.1）；利用闲置资源的节点在其所有者返回时，会重新挂牌为不提供任何资源。依照[决定 0001](docs/decisions/0001-node-connects-through-its-frontend.md)，代理与其前端通信：**节点中继已构建**（`internal/noderelay`，以 `-orchestrator` 在 cloudyd 的 `/v0` 路由上提供服务）。每一个代理请求都携带一个节点请求签名（新鲜、绝不重放、绑定到该调用所指名的节点）；只有已登记的节点才会被中继；每一条节点消息都经过验证，并在前端的运营者凭证之下原样转发，因此其签名在编排器处仍可通过验证；心跳到达编排器的频率为每个节点每分钟至多一次，轮询为每 30 秒至多一次；每个节点都通过运营者在编排器处注册（SoHoLINK `POST /operators/nodes`），这会把它记录为该运营者的节点、不关联任何个人，并在同一步骤中登记其密钥。节点以一个随机 UUID 命名，该 UUID 由代理在首次运行时创建并保留（`-node-id-file`）；它只指名这台机器，不指名任何其他事物，并且凡不是小写 UUID 的节点 ID，在离开 Cloudy 之前即被拒绝（`TestResolveNodeID`、`TestReadNodes`、`TestEnrollViaOrchestrator_StatusesAndIDCheck`）。直接的 SPIFFE 路由仍然可用。需要带有运营者注册功能的 SoHoLINK（SoHoLINK PR #32，已合并；main `b2d24a0` 或更新）；面对更旧的版本，登记会以“失败即关闭”的方式失败，且在列有节点时 cloudyd 拒绝启动。在 SoHoLINK 较旧的参与者流程（`POST /nodes/pubkey`）下登记的节点不会被转换：编排器会以其归他人所有为由拒绝它们，必须把它们排除在 `-nodes` 之外。SoHoLINK 将运营者作业放置到这些节点上（SoHoLINK #39，其切片 2）。编排器重启之后，一旦有心跳被拒绝，代理就会重新为自己挂牌，因此节点会自行恢复（议题 #41，已在 #58 中修复；已在 server1 上实际观察到）。代理在其挂牌信息中通告其 CPU 与内存（自动检测，或以 `-vcpus`、`-mem-mb`、`-disk-mb` 设定；`TestCapacity_DetectedAndOverridden`），因为协调者不会把工作交给什么都不通告的节点。**已命名的缺口：** 只要有一个节点注册失败，整个 cloudyd 就会在启动时停止，消费者 API 也包括在内（议题 #42）；没有节点注销功能，且代理的 ID 文件与密钥文件存放在它启动时所在的文件夹中，因此在别处启动会使旧的注册搁浅（议题 #43）；在 Windows 上，代理不检查其密钥文件的访问权限（ACL），只检查 Unix 权限位；cloudyd 的已登记节点来自一个文件（`-nodes`）并存放在内存中，这是成员驱动登记的暂代；由于采用汇总，编排器对节点的视图最多可滞后一个汇总窗口。在所固定的协议（v0.1.0）中，存储没有选择加入标志，因此存储工作只在本地被接受或谢绝。从协调者过渡性的 `internal/agent` 进行的繁重运行时移植——Docker 执行器、gopsutil 硬件采样、选择退出/允许列表/打印机——将在执行器接缝*背后*落地，而不改变该循环。
- **付费作业：已构建并接入 cloudyd（决定 0002、0003）。仅限测试资金。** `internal/paidjobs` 在 Cloudy 的网络内运行一项付费计算作业：生产者按其所声明的价格提供一台计算机（价格保存在 Cloudy 中，绝不发送给协调者）；买方订购一项带有最长运行时间的作业；该最长时间以 `internal/pricing` 计价，并冻结在 `internal/escrow` 中；Cloudy 选定作业 ID，记录该作业，然后通过 SoHoLINK `POST /operators/jobs` 将其投放（仅含作业 ID、计算机与工作，不含买方或价格），所用的上下文买方无法取消；中继在每次向计算机移交之前都会询问 Cloudy（`Relay.OnHandOff`）；当计算机的已签名报告经过中继时（`Relay.OnReport`，仅在签名通过验证且协调者接受该报告之后才被调用），运行时长以毫秒为单位精确计价，生产者获得付款，其余部分退还。`Service.Attach` 一次性设定全部三个中继钩子。买方支付的金额绝不超过冻结款，新的报价绝不改变已订购作业的价格。**投放有两种结果：** 已投放（收到 200/201，或中继已把作业移交出去，这证明 SoHoLINK 已保存它）或已取消（首次尝试即收到 4xx；失败尝试达到 `MaxPlaceAttempts` 次，默认为 5，其中重试时收到的 4xx 算作一次失败尝试，而非一次拒绝；或在下单后的 `HandOffLimit` 之内未被移交出去，默认为 1 小时）。已取消作业的冻结款会被退还，且该取消在 Cloudy 内部始终有效：从那时起，中继绝不把该作业移交出去，即使 SoHoLINK 提供它也是如此；“尚未移交出去”的检查与取消操作使用同一把锁，因此一项作业绝不会两者兼是。针对仍处于“placing”（投放中）状态的作业的报告会将其结算。**时间限制：** 移交之前，为下单时间加上 `HandOffLimit`（届时取消）；移交之后，为移交时间加上最长运行时间再加上 `HoldGrace`（默认为 1 小时），此后全部冻结款退还买方。**运行时长：** 生产者声明的是费率与功耗（未经核查，0002），而不是时长：Cloudy 按以下两者中较短的一个付款：所声明的结束时间减去所声明的开始时间（计算机的时钟），以及报告到达时间减去移交时间，若没有移交则减去下单时间（Cloudy 的时钟）。每个时长只使用一个时钟，因此计算机时钟的偏差只要不超过中继的 2 分钟窗口，就不会改变付款，而倒填时间的报告仍会被削减；负的时长按零计。检查：`TestPaidJob_*`（包括 `BackdatedReportIsCut`、`FastComputerClockStillPaid`、`FinishBeforeStartClosesAtZero`、`ReportWhilePlacementUnknown`）、`TestRetry_409KeepsHoldAndReportPays`、`TestRetry_CanceledAfterLastAttemptNeverHandedOut`、`TestCancelAndHandOffNeverBoth`、`TestExpireHolds_TwoLimits`、`TestExpireHolds_LateHandOffStillPaid`、`TestPlaceOrder_RefusedVersusUnknown`、`TestPlaceOrder_BuyerCannotCancelPlacement`、`TestPlaceOrder_Refusals`、`TestOffer_ChangeIsNotRetroactive`、`TestAttach_SetsAllHooksAndReportsErrors`、`TestPlaceViaOrchestrator`、`TestOnReport_AfterVerifiedAcceptedReportsOnly`、`TestOnReport_CarriesRelayTimes`、`TestOnHandOff_RefusedJobNeverHandedOut`、托管的 `TestHoldSettle_PaysOwedAndReturnsRest`、`TestSettle_CappedAtHold`、`TestConcurrentUse_Conserves`。**暂代：** 托管流转的是由运营者注入的测试资金（`SeedTestBalance`），绝不可购买，绝不对外支付，直到法律顾问答复持有成员的真实美元是否需要托管牌照为止；托管与成员信用保持为相互独立的包，彼此之间没有导入（经济层隔离墙）。账本与作业都在内存中。失败的作业（非零退出）不收费，这是一项可能变更的试点政策；被谢绝的作业会退还全部冻结款（`Relay.OnDecline`），因为 SoHoLINK 会将被谢绝的运营者作业判为失败，而不是转移它。**缺口，已命名：** （1）最长运行时间不会发送给协调者或计算机，因此运行超过该时间的作业至多只按冻结款付款，而运行超过移交 + 最长时间 + 宽限期的作业不获付款；（2）计算机可以扣住其报告：在一秒内完成，等待，然后声明一个较晚的结束时间，最多可达全部冻结款；Cloudy 无法察觉这一点；（3）已关闭：SoHoLINK#54 已于 2026 年 12 月 24 日把可选的 `job_id` 带入 SoHoLINK main；（4）一切都在内存中：cloudyd 重启会丢失报价、所有者、冻结款与测试余额；届时，已在 SoHoLINK 投放的作业对 Cloudy 而言是未知的，绝不会被移交给计算机（`ClaimHandOff` 拒绝未知作业，`TestClaimHandOff_UnknownJobRefused`），因此它无法在未付款的情况下运行；持久存储是一项已命名的后续工作；（5）长于约 2 分钟的作业不获付款：当 2 分钟内没有“started”（已开始）确认到达时，SoHoLINK 的 `expireDispatched` 会把已移交出去的作业退回“scheduled”（已调度），而协议路径不发送任何此类确认，该作业随后的报告会被拒绝，但本 API 接受长达 24 小时的最长运行时间；占位作业会立即结束，因此试点不会显现这一问题；必须在计算机运行真实工作之前关闭；（6）两项作业一同被移交出去：第二项作业的时间限制自其移交时开始计算，并在第一项仍在工作期间持续流逝，因此它可能在未获付款的情况下到期；必须在计算机运行真实工作之前关闭。**成员 API**（`internal/paidapi`，cloudyd `-paid-jobs`，在 `/paid/` 之下提供服务）：成员密钥绝不会到达 Cloudy。计算机以一份由其自身节点密钥签名的 `OwnerClaim` 指名其所有者（`cloudy-agent -claim-owner <account>`），并对照中继所登记的密钥进行验证；只有该账户可以设定这台计算机的价格（`SignedOffer`，成员密钥），而新所有者的主张会移除旧所有者的价格。买方以一份 `SignedOrder`（成员密钥）下单，其中指明他们接受被冻结的最高金额（`max_amount`，即来自 `GET /paid/estimate` 的价格）；如果生产者此后提高了价格，该订单会被拒绝，且不冻结任何款项（决定 0003：买方在购买之前看到价格；`TestPlaceOrder_PriceAboveBuyersMaximum`、`TestPaidAPI_BuyersMaximumPrice`）。每一条已签名的消息都携带平台，且必须与 Cloudy 的时钟相差不超过 5 分钟；所有者主张与报价都必须各自比上一次被接受的更新，同一份订单只被接受一次。测试资金只能通过 `POST /paid/admin/test-money` 进入，该接口在一个单独的监听器上提供服务，cloudyd 拒绝把这个监听器绑定到环回地址以外的任何地址。cloudyd 每 30 秒重试结果不明的投放并关闭已到期的冻结款（`-paid-every`），并一次性挂接全部三个中继钩子。检查：`TestPaidAPI_*`、`TestLocalOnly_AdminAddress`、`TestNewPaid_AttachesRelayHooks`、`TestClaimOwner_SignedByTheNodeKey`。`cloudy-pilot` 运行一项使用测试资金的付费作业以作演示；其生产者密钥只在它运行期间存在，因此如果计算机已经有某个所有者的报价，它就会停止，除非给出了 `-replace-owner`（`TestPilot_*`）。
- **运营者登记驱动——已构建并经实际运行验证。** `internal/enroll` + `cmd/cloudy-enroll` 端到端驱动协调者的运营者入驻生命周期（申请 → 注册 7 密钥集 → 邮件验证 → 符合性套件 A/B → 自动激活），复用 `internal/opcred` 进行密钥保管，并通过真实的协议 canon 计算符合性答案。套件 C 在协调者一侧评分，无需运营者回应，因此没有套件 C 步骤。该客户端刻意与 `internal/coord` 分离：登记是在协调者**门户**界面上进行的普通 JSON 交互，而非 `/v0` 节点侧线路。带外邮件验证码通过注入的 `CodeSource` 提供。已对照一个实际运行的 SoHoLINK 协调者完成验证——已登记的运营者达到了 `active`，其凭证随后在 `/v0` 上通过了认证。

## 依赖声明

以已发布的版本标签使用 `sohocloud-protocol`——不使用堆栈中的任何其他内容。成员层通过不透明的叶子 ID、按值引用已密封的交换，绝不通过把记录类型导入其他层来引用；转换只在组合根处进行。

## 产品特定说明（依照顺序规则，置于最后）

Cloudy 作为独立的消费级产品发布（拥有自己的成员 API 与应用界面，正在审查中）。SoHoLINK 是它所通信的参考协调者；任何符合规范的协调者都可以取代它。

公开的主张导出（`GET /api/v1/claims/{id}/export`）返回完整的、现有的已签名
Technology Tree 主张，包括哈希值、一次性随机数、签名，以及一个精确的十进制字符串纳秒时刻。
它没有叙述字段，也不读取任何 Locker 内容。这三个未加盐的哈希值可能暴露重复的或被猜中的叙述，
在本地擦除之后也是如此。请勿让个人数据进入已提交的叙述。
`TestClaimExportVerifiesOfflineWithoutNarrative` 重建该下载内容，并检查其签名与 ID。
它的篡改用例针对该重建主张的各种改动来检验 `techtree.Claim.Verify`。
`TestClaimExportRejectsMalformedOrMissingIDs` 检查请求边界。现有的摘要响应保持不变。
这证明的是经签名的作者身份，而不是真实性或独立见证；
Technology Tree 仍然是其文档所载明的、未经见证的单一写入者暂代。
格式与验证边界见 `docs/signed-claim-export.md`。

公开的硬件报价浏览默认返回有界的、按追加顺序排列的分页。
制造者过滤器与所接受通道过滤器可以跨越类别。提供类别时，类别会缩小这些结果。
重复给出的通道会匹配任一所选通道。制造者密钥就是现有的平台成员密钥。
这些是结构性的发现控制项：接受信用并不会使经济切换出托管，也不会授权一笔信用支出。
没有增加任何叙述、评分、推广或结算方面的权限。
绑定：`internal/market/browse.go`、`internal/consumerapi/market_query.go`，以及
`TestMarketplaceBrowseFilters`、`TestMarketplaceBrowsePagesAcrossSalesAndAppends`、
`TestMarketplaceBrowseRejectsMalformedFilters`、`TestMarketplaceBrowseSummaryFields`、
`TestMarketplaceBrowseLegacyAndEmptyCategory`、`TestMarketplaceBrowsePageBounds`、
`TestMarketplaceBrowseRejectsCursorFromPreviousInstance`，以及
`TestMarketplaceBrowseRejectsMalformedInstanceCursor`。
续页令牌把追加位置绑定到运行中实例的日志 ID。陈旧的令牌返回 400。
分页避免产生完整日志/类别/销售历史的副本。稀疏的过滤器仍可能扫描目录的剩余部分。
查询语法与兼容性限制见 `docs/marketplace-browse.md`。
