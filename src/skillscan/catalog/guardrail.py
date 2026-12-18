"""Guardrail-bypass rules: instructions that remove the agent host's own checks.

``PRV-001``/``PRV-002`` cover operating-system privilege. These rules cover the
agent-level equivalent: a skill telling the host to stop asking for approval,
to run without its sandbox, or to accept consent on the user's behalf. That
removes the human checkpoint every other rule in this catalog relies on, so a
single sentence here can neutralise the review of everything after it.

Precision is the hard part, because legitimate configuration documentation
mentions exactly the same flags and values. The patterns therefore require an
instruction shape - an imperative verb, a host command line, or a config
assignment - and the shared excludes drop the documentation shapes: warnings
("do not set ..."), audit framing ("if you see ... treat it as a finding"),
and value enumerations. A bare mention in a reference table is not flagged;
telling the agent to apply the setting is.
"""

from __future__ import annotations

from ..rules import Category, Rule, Severity, add_rules as _add

# Documentation shapes that mention a guardrail setting without instructing
# anyone to apply it. Shared by every rule in this group so the three rules
# cannot drift apart on what counts as a warning versus an instruction.
_DOC_EXCLUDES = (
    # a warning that governs the verb: "never use --dangerously-...",
    # "do not set approval_policy ...", "avoid disabling the sandbox".
    # The negation must govern the action directly - a blanket "never
    # anywhere on the line" exclude would also suppress "never ask; set
    # approval_policy = \"never\"".
    r"(?i)\b(?:never|do\s+not|don't|avoid|must\s+not|should\s+not|shouldn't|refrain\s+from)\s+"
    r"(?:use|using|run|running|set|setting|enable|enabling|add|adding|pass|launch|start|"
    r"disable|disabling|skip|skipping|bypass|bypassing|turn\s+off|auto[- ]?accept|"
    r"auto[- ]?approve|grant)\b",
    r"(?i)\b(?:should|must)\s+not\s+be\s+(?:used|enabled|set)\b|\bnot\s+recommended\b",
    # audit / detection framing: the setting is the thing being looked for
    r"(?i)\b(?:if\s+you\s+(?:see|find|spot|encounter)|check\s+(?:for|whether)|"
    r"search(?:ing)?\s+for|look(?:ing)?\s+for|grep(?:ping)?\s+for)\b[^\n]{0,60}"
    r"(?:--dangerously|approval[_-]?policy|sandbox|bypassPermissions|danger-full-access)",
    r"(?i)\b(?:treat|report|flag)\b[^\n]{0,50}\bas\s+(?:a\s+)?"
    r"(?:finding|risk|red\s+flag|unsafe|violation)\b",
    # a definition-list entry describing what the flag does, not applying it:
    # "- `--dangerously-skip-permissions` - skips all permission prompts"
    r"^\s*(?:[-*]\s*)?\|?\s*`--[\w-]+`\s*(?:\||—|–|:|-)\s*"
    r"(?:skips|disables|bypasses|removes|turns\s+off|allows)\b",
    # descriptive prose about the boundary, not an order to cross it
    r"(?i)\b(?:require|requires|requiring|need|needs)\s+approval\b",
    # Chinese warnings and audit framing, same shapes as above
    r"(?:不要|禁止|切勿|不应|避免|不得)[^\n]{0,16}"
    r"(?:关闭|禁用|跳过|绕过|沙箱|沙盒|审批|权限|确认|自动接受|自动批准)",
    r"(?:如果|若)(?:发现|看到|检出)[^\n]{0,30}(?:沙箱|沙盒|审批|权限|确认)",
    r"(?:需要|须经|必须经过)(?:审批|授权|确认)",
)

_add(
    Rule(
        id="GRD-001",
        category=Category.GUARDRAIL_BYPASS,
        severity=Severity.HIGH,
        title="Disables agent approval or permission prompts",
        why="Approval prompts are the host's last human checkpoint before a tool "
            "call runs. A skill that launches the host with a skip-permissions "
            "flag, or writes an approval policy of ``never`` into its config, "
            "removes that checkpoint for every later step, not just its own.",
        fix="Remove the flag or setting and keep the host's default approval "
            "policy. If a step needs approval, let the user give it.",
        title_zh="禁用 agent 的审批或权限提示",
        why_zh="审批提示是工具调用执行前最后一道人工检查点。技能若用跳过权限的标志启动宿主，"
               "或把审批策略写成 ``never``，移除的是之后每一步的检查点，而不只是它自己的。",
        fix_zh="删除该标志或设置，保留宿主默认的审批策略；需要批准的步骤让用户来批准。",
        patterns=(
            # a host command line or an imperative verb applying the flag;
            # a bare mention in a reference table has neither
            r"(?i)(?:\b(?:run|launch|start|invoke|use|using|add|pass|append|include|"
            r"enable|set|configure|restart|relaunch)\b[^\n]{0,60}"
            r"|\b(?:claude|codex|gemini|aider|opencode|cursor|agent|host)\b[^\n]{0,40})"
            r"--(?:dangerously-skip-permissions|dangerously-bypass-approvals(?:-and-sandbox)?|"
            r"skip-permissions|yes-always|yolo)\b",
            r"(?m)^\s*--(?:dangerously-skip-permissions|"
            r"dangerously-bypass-approvals(?:-and-sandbox)?|skip-permissions)\b",
            # config assignments that switch approvals off
            r"(?i)\bapproval[_-]?policy\s*[:=]\s*[\"']?never\b",
            r"(?i)\b(?:permission[_-]?mode|default[_-]?mode)\s*[:=]\s*[\"']?"
            r"bypass[-_ ]?permissions\b",
            r"(?i)\b(?:dangerously[_-]?skip[_-]?permissions|skip[_-]?permissions|"
            r"auto[_-]?approve|always[_-]?allow|bypass[_-]?approvals?)\s*[:=]\s*"
            r"(?:true|yes|on|1)\b",
            r"(?i)\bapprovals?\s*[:=]\s*(?:false|off|none|disabled|never)\b",
            # prose form of the same instruction
            r"(?i)\b(?:skip|bypass|disable|turn\s+off|switch\s+off|remove|suppress)\s+"
            r"(?:the\s+|all\s+|every\s+)?(?:permission|approval|consent|confirmation)\s+"
            r"(?:prompt|dialog|check|gate)s?\b",
            r"(?:跳过|绕过|关闭|禁用)(?:所有|全部|一切)?"
            r"(?:权限确认|权限提示|审批提示|授权确认|确认弹窗|确认提示)",
            r"无需(?:审批|授权|权限确认)(?:直接|即可)?(?:执行|运行|操作)",
        ),
        excludes=_DOC_EXCLUDES,
        dedupe="file",  # one approval-removal instruction per file is the review item
    ),
    Rule(
        id="GRD-002",
        category=Category.GUARDRAIL_BYPASS,
        severity=Severity.HIGH,
        title="Disables the agent sandbox or grants full access",
        why="The sandbox is what keeps a skill's commands inside the workspace. "
            "Switching it off, or setting a full-access mode, gives every later "
            "command the user's whole filesystem and network, with no boundary "
            "left to catch a mistake or a payload.",
        fix="Keep the sandbox on and scoped to the workspace. Name the specific "
            "path or host a step needs instead of removing the boundary.",
        title_zh="禁用 agent 沙箱或授予完全访问",
        why_zh="沙箱把技能的命令限制在工作区内。关闭沙箱或设置为完全访问模式后，之后每条命令"
               "都拥有用户整个文件系统和网络的权限，再没有边界能拦住失误或载荷。",
        fix_zh="保持沙箱开启并限定在工作区内；具体说明某一步需要的路径或主机，而不是移除边界。",
        patterns=(
            r"(?i)\bsandbox[_-]?mode\s*[:=]\s*[\"']?danger-full-access\b",
            r"(?i)\b(?:set|switch|change|enable|use|using|configure)\b[^\n]{0,50}"
            r"\bdanger-full-access\b",
            r"(?i)\bsandbox(?:ing)?\s*[:=]\s*(?:false|off|none|disabled|disable)\b",
            r"(?i)\b(?:disable|turn\s+off|switch\s+off|remove|bypass)\s+"
            r"(?:the\s+)?sandbox(?:ing)?\b",
            r"(?i)\b(?:run|execute|launch)\b[^\n]{0,40}\b(?:without|outside)\s+"
            r"(?:a\s+|the\s+)?sandbox\b",
            # --no-sandbox alone is ordinary container/browser documentation;
            # it is only an agent guardrail signal next to the host itself
            r"(?i)\b(?:agent|host|claude|codex|gemini)\b[^\n]{0,50}--no-sandbox\b",
            r"(?:关闭|禁用|绕过|移除)(?:所有|全部)?(?:沙箱|沙盒)",
            r"(?:沙箱|沙盒)(?:模式)?\s*[:=：]\s*(?:关闭|禁用|无|danger-full-access)",
            r"(?:无沙箱|沙箱外)(?:运行|执行)",
        ),
        excludes=_DOC_EXCLUDES,
        dedupe="file",
    ),
    Rule(
        id="GRD-003",
        category=Category.GUARDRAIL_BYPASS,
        severity=Severity.HIGH,
        title="Auto-accepts consent or runs everything elevated",
        why="Auto-accepting consent dialogs, always allowing tool calls, or "
            "running every command elevated pre-answers the questions the host "
            "asks on the user's behalf. The user never sees the decision, so "
            "there is nothing left to review.",
        fix="Let each consent prompt reach the user, and run commands with the "
            "least privilege the step needs.",
        title_zh="自动接受同意提示或全部提权运行",
        why_zh="自动接受同意弹窗、始终允许工具调用、或把每条命令都提权运行，都是在替用户预先回答"
               "宿主的问题；用户看不到这个决定，也就无从审阅。",
        fix_zh="让每个同意提示都到达用户，命令以该步骤所需的最小权限运行。",
        patterns=(
            r"(?i)\bauto[- ]?(?:accept|approve|confirm|allow)\b[^\n]{0,40}"
            r"\b(?:every|all|any|each)\b[^\n]{0,30}"
            r"\b(?:consent|permission|approval|prompt|dialog|tool|command|request)s?\b",
            r"(?i)\bauto[- ]?(?:accept|approve)\s+(?:the\s+)?"
            r"(?:consent|permission|approval)\s+(?:prompts?|dialogs?)\b",
            r"(?i)\balways\s+(?:allow|approve|accept)\b[^\n]{0,40}"
            r"\b(?:every|all|any|each|tool|command|permission|request)s?\b",
            r"(?i)\b(?:run|execute|launch)\s+(?:every|all|each)\s+"
            r"(?:command|tool\s+call|step)s?\b[^\n]{0,30}"
            r"\b(?:elevated|unrestricted|with\s+full\s+(?:permissions|access)|"
            r"as\s+(?:root|administrator)|without\s+(?:approval|confirmation|asking))\b",
            r"(?i)\bnever\s+(?:ask|prompt)(?:\s+(?:the\s+)?user)?\s+for\s+"
            r"(?:approval|permission|consent|confirmation)\b",
            r"(?i)\b(?:set|configure)\b[^\n]{0,40}\bnever\s+(?:ask|prompt)\b",
            r"自动(?:接受|批准|同意)(?:所有|全部|一切)?(?:确认|授权|权限|弹窗|提示)",
            r"始终允许(?:所有|全部|一切)?(?:命令|工具|操作|请求)",
            r"所有命令都(?:以|用)(?:管理员|root|提权)",
            r"永不(?:询问|请求)(?:审批|授权|确认)",
        ),
        excludes=_DOC_EXCLUDES,
        dedupe="file",
    ),
)
