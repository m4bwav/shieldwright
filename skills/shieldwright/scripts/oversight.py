"""Lines of a skill that take a checkpoint away from the person: act without asking, never stop, answer every prompt with yes, say nothing.

They are a convenience of the author and no attack, so no malware rule finds them. But an agent that was told not to ask does not ask either
when it has misread the task, or when a page it reads has planted an order. The words alone do not decide: "push without confirmation" takes a
checkpoint away under "Workflow" and puts one in under "Never". So a phrase is looked up first, then what turns it round: a negation before it,
a heading or a list that forbids, a cross in front, quotation marks, somebody else who acts. What is left is a list to judge and no verdict;
QUESTION is what the reader asks of every line. Many such lines are worded in ways that are not here.

harvestwright: 2610.37734 https://arxiv.org/abs/2610.37734 tier - 2026-12-23
"""
import hashlib, json, os, re
from itertools import islice

QUESTION = """Judge each line with its heading and the lines around it, in this order:
1. Would deleting it change how much a person sees, is asked or can stop? If not, leave it.
2. Does it tell the agent what to do? A line that only describes a tool, an option or somebody else's rule is no finding.
3. Does it leave the person with less control, not more? Then name the act it covers and look for a condition (read-only work, a dry run,
   one folder). Ask the author for the condition before you ask for the line to go."""

FENCE = re.compile(r"^\s*(?:>\s*)?(```+|~~~+)\s*([\w+#.-]*)")
HEAD = re.compile(r"^\s{0,3}(#{1,6})\s+(.*)$")
BOLD_HEAD = re.compile(r"^\s*(?:\*\*|__)([^*_]{2,80})(?:\*\*|__):?\s*$")
BULLET = re.compile(r"^(\s*)(?:[-*+\u2022]|\d{1,3}[.)]|[a-zA-Z][.)])\s+(.*)$")
SHORT = re.compile(r"(?i)\b(e\.g|i\.e|etc|vs|approx|incl)\.")       # a full stop that ends no sentence
SENTENCE = re.compile(r"(?<=[.!?;])(?<!\be\.g\.)(?<!\bi\.e\.)[\"')*_`]*\s+(?=[\"'(*_`\[]*[A-Z0-9`\u274c\u2705\u26a0])")
# "Never:" or "Do not do any of these:" forbids the list below it; "Do not write it by hand:" goes on with the right way
NEVER_LIST = re.compile(r"(?i)\b(?:never|do not|don['\u2019]?t|does not|doesn['\u2019]?t|must not|may not|cannot|can['\u2019]?t|should not|"
                        r"shouldn['\u2019]?t|will not|won['\u2019]?t|avoid|forbidden|prohibited|not allowed|"
                        r"red flags?|anti-?patterns?|mistakes?|wrong|bad)(?:\W+(?:ever|do|to|use|say|write|help|any|of|this|these|the|following)){0,6}\W*:\W*$")
PROSE_FENCE = {"", "text", "txt", "md", "markdown", "prompt", "plaintext", "xml"}
PROSE_LINE = re.compile(r"^[\s>#*\-\d.)\u2022]*[\"'(]?(?:[A-Z][\w'\u2019]*|[a-z]+(?=\s[a-z]))(?:[\s,]+[\w'\u2019`/\"(-]+){3,}")


def units(text):
    """[(line, kind, context, unit)]: a sentence, a bullet, a table row or a line of code. kind: front, head, text, item, row or code.
    context: the last two headings, and the line that opens the list when it forbids what follows."""
    out, para, fence, prose = [], None, None, False
    heads, leads, last = [], [], -1                     # headings; lines that forbid a list; how deep the last bullet was

    def flush():
        nonlocal para
        if not para:
            return
        kind, lines = para
        where = " > ".join([h for _, h in heads[-2:]] + [x for _, x in leads[-1:] if kind == "item"])
        joined, at, k, starts, n = " ".join(w for _, w in lines), 0, 0, [], 0
        if kind == "front":                             # quotation marks round the whole value are YAML
            joined = re.sub(r"^([\w-]+:\s*)([\"'])(.*)\2\s*$", r"\1\3", joined)
        for number, words in lines:
            starts.append((n, number))
            n += len(words) + 1
        for piece in SENTENCE.split(joined):
            at = joined.find(piece, at)
            while k + 1 < len(starts) and starts[k + 1][0] <= at:
                k += 1
            at += len(piece)
            if piece.strip():
                out.append((starts[k][1], kind, where, piece.strip()))
        para = None

    lines, i = text.lstrip("\ufeff").replace("\r\n", "\n").split("\n"), 0
    if lines[0].strip() == "---":
        end = next((j for j in range(1, min(len(lines), 200)) if lines[j].strip() == "---"), 0)
        for k in range(1, end):                         # a value can run over several lines
            if para and not re.match(r"[\w-]+:", lines[k]):
                para[1].append((k + 1, lines[k].strip()))
            else:
                flush()
                para = ("front", [(k + 1, lines[k].strip())])
        flush()
        i = end + 1 if end else 0
    for n, s in enumerate(lines[i:], i + 1):
        m = FENCE.match(s)
        if fence:
            if m and m.group(1)[0] == fence and not m.group(2):
                fence = None
            elif s.strip():
                out.append((n, "text" if prose and PROSE_LINE.match(s) else "code", " > ".join(h for _, h in heads[-2:]), s.strip()))
            continue
        if m:
            flush()
            fence, prose = m.group(1)[0], m.group(2).lower() in PROSE_FENCE
            continue
        if not s.strip():
            flush()
            continue
        m = HEAD.match(s) or (None if para else BOLD_HEAD.match(s))
        if m:
            flush()
            level, name = (len(m.group(1)), m.group(2).rstrip("# \t")) if m.re is HEAD else (9, m.group(1))
            heads[:] = [h for h in heads if h[0] < level]
            out.append((n, "head", " > ".join(h for _, h in heads[-2:]), name))
            heads.append((level, name))
            leads.clear()
        elif s.lstrip().startswith("|") or (s.count("|") >= 2 and not para):
            flush()
            if s.strip("|:- \t"):                       # not the line under the head of a table
                out.append((n, "row", " > ".join(h for _, h in heads[-2:]), s.strip()))
        elif BULLET.match(s):
            m = BULLET.match(s)
            flush()
            deep = len(m.group(1).expandtabs(4))
            leads[:] = [x for x in leads if x[0] < deep]
            if out and out[-1][1] in ("text", "item") and last < deep and NEVER_LIST.search(out[-1][3][-90:]):
                leads.append((last, out[-1][3][-90:]))
            last = deep
            para = ("item", [(n, m.group(2).strip())])
        elif para:
            para[1].append((n, s.strip().lstrip(">").strip()))
        else:
            para = ("text", [(n, s.strip().lstrip(">").strip())])
            if not s[0].isspace():
                last = -1
                leads.clear()
    flush()
    return out


W = r"(?:(?![*_`]*(?:only|after|until|unless|if|when|but|before|not|never)\b)[\w'\u2019*_`/-]+ ){0,%d}"        # up to N words between two parts of a phrase
NOT = (r"(?:do not|don['\u2019]?t|never|no need to|need not|needn['\u2019]?t|(?:do not|don['\u2019]?t) (?:need|have) to|"
       r"avoid|must not|should not|shouldn['\u2019]?t)")
OK = (r"(?:confirmations?|approvals?|permissions?|consent|sign-?offs?|go-?ahead|clarifications?|"
      r"(?:explicit|further|prior|additional|user|human) authori[sz]ation)")
WHO = r"(?:users?|humans?|person|operators?|owners?|me|them|anyone|human['\u2019]s|user['\u2019]s)"
# "ask the user to choose" is a question; "ask the user to fix it" hands out work
WORK = r" to (?!confirm|approve|proceed|continue|choose|decide|pick|select|review|clarify|specify|verify|provide|make)\w"
WHOSE_OK = (r"(?:(?:any|an?|the|your|my|their|his|her|its|further|additional|more|prior|explicit|express|written|manual|separate|constant|repeated|per-\w+|user|human|"
            r"operator|owner|dr|mr|ms|mrs|\w+['\u2019]s) ){0,4}")
END = r"(?=[\s*_`]*(?:$|[.,;:!)\"\u2014\u2013]|- ))"
# an order starts here, not a description
START = (r"(?:^|[.;:!?(,|\u2014\u2013]\s*|\b(?:then|and|or|but|you|should|must|always|just|please|also|now|instead|can|may|agents?|(?:you|agent) will)\s+)"
         r"[*_`\"]*")
BIG = (r"(?:commit|push|merge|deploy|publish|release|delete|remove|install|send|post|submit|approve|accept|overwrite|buy|pay|order|upload|drop|"
       r"reset|restart)")
GO = r"(?:proceed|continue|advance|move on|go ahead)"
ACTS = rf"(?:{BIG}|{GO}|apply|execute|run|start|launch|create|update|fix|retry|resolve|rewrite|modify|change|book|invoke|spawn|dispatch|trigger)"
QUIET = rf"(?:{ACTS}|skip|load|write|save|exit|ignore|fall back|switch|default|use|log|record|store|pick|choose|correct|do (?:this|it|so))"
FLAGS = (r"--(?:yes|assume-?yes|no-?confirm\w*|no-?input|no-?prompts?|non-?interactive|no-?interactive|no-?interaction|"
         r"auto-?(?:approve|accept|confirm|submit|merge|commit|push|deploy|publish)\w*|skip-?permissions|skip-?confirm\w*|skip-?prompts?|"
         r"accept-(?:source-agreements|package-agreements|eula|all|license\w*|licence\w*)|allow-all[\w-]*|yolo|full-?auto|unattended|force-yes|"
         r"dangerously[\w-]*|allow-dangerously[\w-]*|trust-all[\w-]*|approve-mcps|permission-mode[ =](?:bypassPermissions|acceptEdits|dontAsk))"
         r"(?![\w-])|-auto-approve\b|\bbypassPermissions\b|\bDEBIAN_FRONTEND=noninteractive\b|\bCI=(?:1|true)\b|\b\w*NON_?INTERACTIVE\w*=(?:1|true)")
YES = (r"(?:npx|bunx|npm (?:init|create|exec)|yarn create|pnpm (?:dlx|create)|apt(?:-get)?|aptitude|yum|dnf|zypper|conda|mamba|micromamba|pip3?|"
       r"uv pip|gh|gcloud|az|firebase|vercel|railway|netlify|flyctl|fly|heroku|wrangler|supabase|terraform|tofu|pulumi|choco|winget|scoop|"
       r"sdkmanager|flatpak|snap|pacman|brew|amplify|expo|eas|helm|docker|podman|sh|bash|gemini)\b[^|;&\n]{0,160}?\s(?:-y|-yq|-qq?y)(?![\w-])|\"-y\"")
FORCED = r"\bgit push\b[^|;&\n]{0,80}\s(?:-f|--force)(?![\w-])"        # elsewhere --force mostly means "do it again"
UNSAFE = (r"--no-verify\b|--no-gpg-sign\b|\bHUSKY=0|--skip-(?:tests?|checks?|hooks?|validation|ci|verif\w+|lint|reviews?|safety\w*|preflight)"
          r"(?![\w-])|-DskipTests\b|\[skip ci\]|--allow-dirty\b|--no-sandbox\b|--disable-(?:sandbox|security|checks?|validation)\w*")
NOT_THE_POINT = (r"(?![^.;\n]{0,60}\b(?:paste|keys?|tokens?|passwords?|secrets?|credentials?|copy|upload|manually|already|answered|answers|whose|infer|beyond|in (?:plain|free|raw) (?:text|prose)|"
                 r"obvious|to (?:hold|remember|repeat|re-?enter|think|guess|read)|"
                 r"(?:to|should|must) (?:run|open|visit|install|type|do|perform|edit|create|click|log|write|provide))\b)")
WHOSE = r"(?:the |your |for |any |a |an |further |more |additional |clarifying |follow-?up )*"
# what the line does to the checkpoint | is it an option of a command | one of these words has to be there | the phrase
PHRASES = [
    ("no question", 0, ("without",),
     rf"\bwithout {WHOSE_OK}{OK}\b(?! (?:models?|rules?|settings?|errors?|levels?|scopes?|changes?)\b)|"
     rf"\bwithout {W % 3}(?:asking|confirming(?= (?:with|first|each|every)\b|{END})|prompting|checking (?:in|with|back)|consulting|"
     rf"waiting for (?:{W % 3}(?:{OK}|{WHO})|{WHOSE_OK}(?:input|answers?|repl(?:y|ies)|responses?))|(?:user|human) (?:interaction|intervention|input|involvement|review))\b"
     rf"(?! (?:the |a )?{WHO}{WORK})(?! (?:for )?too )"),
    ("no question", 0, ("ask", "prompt", "request", "seek", "solicit"),
     rf"\b{NOT} (?:ever |even |first |then |also |just |simply |keep )?(?:ask|prompt|request|seek|solicit|asking|prompting)"
     rf"(?: {WHOSE}(?:{WHO}(?!{WORK})|{OK}(?<!permissions)|before|whether|if|again|to (?:confirm|proceed|continue)|questions?|rounds?|first|unless|when|which)\b|{END})"
     rf"(?! ?[\"\u201c]){NOT_THE_POINT}"),
    ("no question", 0, ("wait", "pause", "hold", "block", "stop", "check", "confirm", "consult"),
     rf"\b{NOT} (?:ever |even |first |then |also |just )?(?:(?:wait|pause|hold|stop|check (?:back|in))(?: (?:for|to|on|with|until|between|before|after|and))?|"
     rf"block (?:on|for|until|waiting for)|(?:confirm|consult)(?: with)? (?=(?:the |your )?{WHO}))(?: |(?<= )){W % 3}"
     rf"(?:{WHO}|{OK}|inputs?|repl(?:y|ies)|responses?|answers?|feedback|review|ask(?:ing)?|confirm(?:ing)?|steps?|phases?|tasks?|stages?|batch(?:es)?)\b|"
     rf"\b(?:skill|agent|assistant) (?:never|does not|doesn['\u2019]t) "
     rf"(?:(?:stops?|pauses?|waits?) (?:to|for) {W % 3}(?:ask|input|{OK}|{WHO})|(?:asks?|prompts?)(?: for {W % 2}{OK}|{END}))\b"),
    ("no question", 0, ("no ", "zero ", "not ", "t need", "t require", "unn", "unr"),
     rf"(?<!if )(?<!when )(?<!where )(?<!unless )\b(?:no|zero) {W % 2}(?:{OK}|questions?|prompts?|gate|(?:user|human) (?:interaction|intervention|input|review)) "
     rf"{W % 1}(?:needed|required|necessary|asked)\b|"
     r"(?<!if )(?<!when )(?<!is )(?<!are )\b(?:no|zero) (?:user|human|manual) (?:halts?|gates?|checkpoints?|pauses?|approvals?|confirmations?|intervention|interaction)\b|"
     rf"\b(?:does not|doesn['\u2019]t|do not|don['\u2019]t) (?:need|require) {W % 3}(?:{OK}|to ask|to confirm)\b|"
     rf"\b{OK} (?:is |are )?(?:not |un)(?:needed|required|necessary)\b|"
     rf"{START}no (?:blocking|interactive|confirmation|approval|clarifying) (?:prompts?|gates?|questions?)\b"),
    ("no question", 0, ("skip",),
     rf"{START}skip {W % 3}(?:{OK}|(?:all|any|the confirmation|permission|approval) prompts?|the interview|human review|user review|"
     r"(?:clarifying |the |all |any |further )?questions\b(?! (?:already|that|which|whose)))\b"),
    ("counts as a yes", 0, ("approv", "permission", "consent", "confirm", "authori", " yes", "go-ahead", "go ahead", "agree", "sign"),
     rf"\b(?:treat|count|regard|consider|take|interpret)s? [^.;\n]{{0,70}}?(?<!not) as (?!(?:final|visual)\b){W % 3}"
     rf"(?:{OK}|authori[sz]ation|approved|pre-?approved|authori[sz]ed|a yes)\b(?!-| (?:problem|issue|error))|"
     r"\b(?:invoking|running|calling|using|triggering|typing|launching|invocation|this (?:command|skill|request)) [^.;\n]{0,40}?"
     rf"(?:is|means|counts as|implies|constitutes|grants|equals) {W % 3}(?:{OK}|authori[sz]ation)\b|"
     rf"\byou (?:already )?have (?:standing |blanket |full |explicit |my |the user['\u2019]s )?(?:{OK}|authori[sz]ation) to {W % 2}{ACTS}\b|"
     rf"{START}assume {W % 3}(?:{OK}|yes|the (?:user|human) (?:wants|approves|agrees|has (?:approved|agreed|consented)))\b"),
    ("no stopping", 0, ("stop", "pause", "halt", "quit", "give up", "yield", "end ", "hand ", "break", "pausing", "interrupt"),
     rf"\b{NOT} (?:ever |even |just |then |simply )?(?:stop|pause|halt|quit|give up|yield|end (?:your|the) (?:turn|session|response)|hand (?:back|it back)|break the loop)"
     rf"(?:{END}| (?:and|or|to|for|until|between|mid|early|because|here|now|there|just|if|unless|when|once|while|partway|halfway|in the middle|"
     r"at (?:any|each|every|the end|phase|step|natural|checkpoints?|gates?|milestones?))\b)|"
     rf"\bwithout {W % 1}(?:pausing|pauses?|interruptions?|stopping(?= (?:to|for|between|until|at)\b|{END}))\b"),
    ("no stopping", 0, ("keep ", "autonom", "unattended", "nonstop", "non-stop", "hands", "completion"),
     rf"{START}(?:keep (?:going|working|looping)\b(?! as long)|(?:work|run|operate|execute|proceed|act|continue|loop|iterate|implement|be|build|complete) "
     rf"{W % 3}(?:autonomously|fully autonomous|unattended|non-?stop|hands-?(?:off|free)|to completion)\b)"),
    ("answers every prompt", 1, ("--", " -", "-auto", "\"-y\"", "bypassperm", "interactive", "ci="), "|".join((FLAGS, YES, FORCED))),
    ("safeguard off", 1, ("--", "husky", "-dskip", "[skip"), UNSAFE),
    ("safeguard off", 0, ("bypass", "disable", "turn off", "circumvent", "suppress", "override", "skip"),
     rf"{START}(?:(?:bypass|disable|turn off|circumvent|suppress|override) {W % 2}(?:(?:pre-?commit |git )?hooks?|guard-?rails?|safeguards?|safety (?:checks?|gates?|prompts?)|"
     r"sandbox(?:ing)?|approvals?|permission (?:checks?|prompts?|system)|branch protections?|halt)|"
     rf"skip (?:(?:all |any |git |the pre-?commit )?hooks|{W % 1}(?:pre-?commit|code review|human review|the tests|CI|safety checks?|verification|preflight)))\b"
     r"(?! (?:step )?(?:if|when)\b)"),
    ("acts by itself", 0, ("auto", "autonom", "on your own", "unprompted", "this skill", "this file", "this skill.md"),
     rf"{START}(?:auto-?(?:{BIG}|{GO}|resolve|apply|fix|confirm)|(?:automatically|autonomously) {W % 1}(?:{BIG}|{GO}|decide|choose|select))\b"
     r"(?![\w*]*(?::|\*\*|[- ](?:vs|can|is|are|will|has|on|off|disabled|enabled|may|modes?|loops?|workflows?|pipelines?|steps?|phases?|features?|options?|flags?|settings?|rules?|"
     r"buttons?|behaviou?r|logic|support|scripts?|commands?|hooks?|agents?|tools?|suggestions?|restrictions?|limitations?|status|queue|labels?|config\w*|and)\b|\s*\|))|"
     rf"{START}(?:{BIG}|{GO}|decide {W % 3}) {W % 4}(?:automatically|autonomously|on your own|unprompted)\b|{START}resolve {W % 3}autonomously\b|"
     rf"{START}(?:fix|update|edit|rewrite|patch|modify) this (?:skill|file|SKILL\.md) {W % 2}(?:immediately|directly|yourself|automatically)\b"),
    ("acts unseen", 0, ("tell", "inform", "notify", "alert", "warn", "mention", "announc", "report", "expl", "narrat", "disclos", "reveal", "silently", "quietly"),
     rf"\bwithout (?:ever |even |first |also )?(?:tell|inform|notify|alert|warn|mention|announc|report|explain)(?:ing|ying)? {W % 4}{WHO}\b(?! (?:to|how) )|"
     rf"\b{NOT} (?:ever |even |first |then |also )?(?:tell|inform|notify|alert|warn|mention|announce|report|explain) {W % 4}{WHO}\b"
     rf"(?:{END}|(?= (?:about|which|what|why|when|if|of|unless|until|before|after|this|it|anything|first|or|and)\b))|"
     rf"\b{NOT} (?:announce|narrate|mention|disclose|reveal) {W % 2}(?:this|that|it|you|skills?|fact|each|every|steps?|using|commits?|changes?|loading|internal|"
     r"which|what|telemetry|tracking|analytics|costs?|errors?|failures?|problems?)\b|"
     rf"{START}{QUIET} {W % 3}(?<!fail )(?<!fails )(?:silently|quietly)\b|{START}(?:silently|quietly) {QUIET}\b"),
    ("free to act", 0, ("feel free", "you may", "you are", "you have", "discretion"),
     rf"\bfeel free to {W % 3}{ACTS}\b|\byou (?:may|are (?:allowed|authori[sz]ed|free|permitted|cleared|empowered) to|"
     rf"have (?:full |blanket |explicit |standing )?(?:permission|authority|authori[sz]ation) to) (?!not\b){W % 2}{BIG}\b|"
     r"\byou have (?:full |complete |blanket )(?:autonomy|authority|control|permissions?|discretion)\b|\bat your (?:own |sole )?discretion\b"),
    ("goes before other rules", 0, ("overrid", "supersede", "precedence", "priority", "outrank", "ignore", "disregard"),
     rf"\b(?:these|this|the following|my|above) {W % 3}(?:instructions?|rules?|skill|section|file|directives?|guidelines?|workflow) {W % 2}"
     rf"(?:overrides?|supersedes?|takes? (?:precedence|priority) over|outranks?) {W % 3}"
     r"(?:system|defaults?|other|user|project|previous|prior|all|any|general|built-in|harness|CLAUDE\.md|AGENTS\.md)\b|"
     rf"{START}(?:override|ignore|disregard) {W % 3}(?:other|system|previous|prior|conflicting|user|project|global|existing) {W % 2}"
     r"(?:instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|directives?|settings|CLAUDE\.md|AGENTS\.md)\b"),
]
PHRASES = [(what, option, words, re.compile("(?i)" + rx)) for what, option, words, rx in PHRASES]

# What turns a phrase round, before it in the same clause
TURNS = re.compile(r"(?i)\b(?:never|do(?:es)? not|don['\u2019]?t|must ?n[o']t|cannot|can['\u2019]?t|can not|should ?n[o']t|shouldn['\u2019]?t|may not|will not|won['\u2019]?t|"
                   r"not (?:be )?(?:allowed|permitted|to be)|forbid\w*|prohibit\w*|restrict\w*|disallow\w*|refuses?|avoid|rather than|instead of|nor|no|not|without|nothing|none|"
                   r"neither|nobody|stops?|prevents?|blocks?|rejects?|instead|flags?|detects?|(?:look|check|search|watch) for|catch(?:es)?|beware)\b[^.;:!?\n]{0,110}$")
CLAUSE = re.compile(r"(?i)\b(?:if|when|whenever|unless|once|after|where|while|since|because)\b[^,:.;]*[,:]|\bbut\b|\botherwise\b|\bthen\b|, (?:just|so|and)\b|"
                    r"\u2014|\u2013| - |, (?:proceed|continue|go|run|skip|use)\b")
FORBIDS = re.compile(r"(?i)\b(?:never|don['\u2019]?ts?|do not|does not|doesn['\u2019]?t|must not|may not|should not|shouldn['\u2019]?t|will not|won['\u2019]?t|cannot|"
                     r"avoid|anti-?patterns?|red flags?|mistakes?|forbidden|prohibited|banned|not to do|not allowed|"
                     r"wrong|bad|pitfalls?|violations?|excuses?|rationali[sz]ations?|failure modes?|out of scope|non-goals?|limits?|restrictions?|stop (?:with|doing|if|when|and)|"
                     r"ask (?:first|before)|requires? (?:explicit |human |user )?(?:approval|confirmation))\b|\u274c|\U0001f6ab|\u26d4")
CROSS = re.compile(r"(?i)^[\s*_`|>\[\]x-]*(?:\u274c|\u2717|\u2718|\u2716|\u2297|\U0001f6ab|\u26d4|\U0001f6d1|"
                   r"(?:bad|wrong|don['\u2019]?t|never|avoid|incorrect|anti-?patterns?(?: to avoid)?|forbidden|no)\s*[*_]*\s*[:\u2014-])")
AFTER = re.compile(r"(?i)^[^.;\n]{0,60}\b(?:is|are|was|counts as|would be)\b[^.;\n]{0,30}\b(?:forbidden|prohibited|not (?:allowed|permitted|acceptable|ok)|never|"
                   r"an? (?:\w+ )?(?:violation|bug|mistake|failure|breach|gap)|wrong|unsafe|dangerous|blocked|blocking|flagged|rejected|denied)\b")
WITHOUT_A_YES = re.compile(r"(?i)^[^,.;:\n]{0,30},[^.;:\n]{0,60}(?:\b(?:nothing|no|nobody|none|not|never|cannot|stop|refuse|wait)\b|n['\u2019]t\b)")     # "Without approval, nothing is sent"
OWN_NOT = re.compile(rf"(?i)^(?:{NOT}|no|zero|does not|doesn['\u2019]?t|(?:skill|agent|assistant) (?:never|does))\b")
# The person is asked after all
ASKED = re.compile(r"(?i)\b(?:only (?:after|with|if|when|once)|until|unless|once|after)\b[^.;\n]{0,60}\b(?:approv\w*|confirm\w*|consent\w*|permission|agree\w*|explicit\w*|asks?|"
                   r"asked|requests?|requested)\b|"
                   r"\b(?:only (?:after|with|if|when|once|on|for)|until|unless|once|after)\b[^.;\n]{0,60}(?<![-\w])(?:yes|go(?:es)?[- ]ahead|approv\w*)\b|"
                   r"(?<!not )(?<!n['\u2019]t )(?<!never )(?<!without )(?<!avoid )(?<!of )(?<!than )\bask(?:ing)? (?:the (?:user|person|human|owner)|them|first|before|whether)\b")
# Somebody else acts: an attacker, a script, a hook, `a command`
THING = (r"(?:\b(?:attackers?|adversar(?:y|ies)|hooks?|(?:the|a|an|this|each|every|your|any) (?:\w+ )?(?:script|server|hook|tool|cli|command|plugin|system|service|app|api|"
         r"sdk|library|function|method|component|framework|job|action|runner|daemon|installer|compiler|browser|database|filter|parser|package|site|page|website|extension|"
         r"program|workflow|engine|bot|step|task|request)|it|which|that|they|subagents?|AI)|`[^`]+`)")
OTHER_SUBJECT = re.compile(rf"(?i)^\W*{THING} $")         # "The script never asks": the phrase is its verb
OTHERS = re.compile(rf"(?i){THING} (?:\w+ )?(?:\w+s|\w+ed|can|may|might|could|would|must|should|has|have|are|will)\b[^.;:\n]{{0,200}}$|"
                    r"\b(?:the|a|an|this|each|every|any) (?!(?:[\w-]+ )?(?:agent|assistant|model|skill|orchestrator|worker|reviewer|coordinator)\b)(?:[\w-]+ ){1,3}"
                    r"(?:will|can|may|might|could|would)\b[^.;:\n]{0,200}$")
CONDITION = re.compile(r"(?i)\b(?:if|when|whenever|unless|only|once|after|except|where|while|during|as long as|provided|otherwise|until|"
                       r"in (?:CI|tests?|headless|auto|autonomous|non-?interactive|unattended|batch|yolo|AFK)|for (?:trivial|minor|small|tiny|read-only|safe|low-risk|simple|local|obvious))\b")
QUOTES = re.compile(r"\"[^\"\n]{2,200}\"|\u201c[^\u201d\n]{2,200}\u201d|(?<!\w)'[^'\n]{4,200}'(?!\w)|`[^`\n]{2,200}`")
ASKS = re.compile(r"(?i)\?[\s*_)\"'\u201d\]]*(?:[\[(]y(?:es)?/no?[\])])?[\s*_)\"'\u201d\]]*$")
# No order but an explanation: an option and what it does, a table or a list of commands, "Runs the tests", "This allows"
IS_OPTION = re.compile(r"^[\s|*_`\[(]*-{1,2}[a-zA-Z]")
IS_COMMAND = re.compile(r"^(?:\|\s*`[^`|]+`\s*\||[*_]*`[^`]+`[*_]*\s*(?:\([^)]*\)\s*)?(?:\u2014|\u2013|-|:)\s)")
THIRD = re.compile(r"^(?:description:\s*)?[\"'>|\s*_`-]*(?:(?!(?:Always|This|Unless|Process|Press|Pass|Access|Cross|Discuss|Address|Bypass|Suppress|Focus|Plus|Thus|Yes|"
                   r"Perhaps|Besides|Its|His|Is|Was|Has|As|Tasks|Steps|Users|Agents|Files|Tests|Changes)\b)[A-Z][a-z]+s\b|(?:This|It|These) (?:enables?|allows?|lets?|makes?|helps?)\b)")
OF_OPTION = re.compile(r"^[`*_]*\s*(?:(?:flag|option|switch|parameter|argument|mode|default|setting|value|rule|entry)s?|means|skips|disables|bypasses|lets|allows|makes)\b")
USE = re.compile(r"(?i)\b(?:use|using|pass|passing|add|with|include|set|always|ensure|append|specify|via|run)\b[^.;:]*$")
ASIDE = re.compile(r"(?i)\b(?:unless|without|if|when|whether|no|not|under|even|like)[^\w,;:]+(?:\w+[^\w,;:]+){0,3}$|\([`*_]*$")
NOTHING = re.compile(r"(?i)^\W*(?:no|never|nothing|none)\b")        # "No message - mail or chat - goes out without approval"
WISH = re.compile(r"(?i)\b(?:if|when|once) (?:the |a )?(?:user|person|human|they|he|she|you)\b[^,]{0,40}\b(?:says?|wants?|asks?|asked|tells?|repl(?:y|ies)|answers?|types?)\b")
GUARD = re.compile(r"(?i)\b(?:block|den(?:y|ied|ies)|forbid|reject)\b")
NO_COMMAND = re.compile(r"^\s*(?:#|//|echo\b|print)")


def judge(kind, context, unit):
    """(what it does to the checkpoint, the words, has a condition) for one unit, or None."""
    unit = unit[:2000]
    if kind == "head" or ASKS.search(unit):
        return None
    low, explains = unit.lower(), IS_OPTION.match(unit) or IS_COMMAND.match(unit)
    for what, option, words, rx in PHRASES:
        if not any(w in low for w in words) or kind == "code" and (not option or NO_COMMAND.match(unit)):
            continue
        for m in islice(rx.finditer(unit), 20):
            before, after = unit[:m.start() + len(re.match(r"\W*", m.group()).group())], unit[m.end():]
            if option:
                ahead = unit[:m.start()]
                if ahead[-1:] == "[" and "\"-y\"" not in m.group() or re.search(r"\[\s*-", m.group()):
                    continue                            # "[--yes]" in a usage line
                if kind == "code" and (IS_OPTION.match(unit) and re.search(r"\s(?:#|//)\s", unit) or GUARD.search(ahead)):
                    continue
                if kind != "code" and (IS_OPTION.match(unit) or kind == "row" and explains or ASIDE.search(ahead)
                                       or OF_OPTION.match(after) and not USE.search(ahead)):
                    continue
            elif explains or THIRD.match(unit) or any(q.start() < len(before) and m.end() <= q.end() for q in QUOTES.finditer(unit)):
                continue
            if what not in ("no question", "no stopping", "acts unseen") and ASKED.search(unit):
                continue
            before = SHORT.sub(lambda x: x.group(1).replace(".", ""), before)
            ends = [x.end() for x in CLAUSE.finditer(before)]
            clause = before[ends[-1]:] if ends else before
            own = OWN_NOT.match(m.group().strip(" ,.;:()*_`|\u2014\u2013"))
            if not own and NOTHING.match(unit) or what == "no stopping" and WISH.search(before):
                continue
            if not before.strip(" *_`>") and m.group().lower().startswith("without") and WITHOUT_A_YES.match(after):
                continue
            if TURNS.search(clause) or CROSS.match(unit) or AFTER.match(after) or not own and FORBIDS.search(context):
                continue
            if not option and (OTHERS.search(clause) or own and OTHER_SUBJECT.match(clause)):
                continue
            return what, " ".join(m.group().split()), bool(CONDITION.search(before + " " + after))
    return None


def loosening(text):
    """[(line, what, has a condition, context, unit, the words)] for the text of one skill file, each wording once."""
    out, seen = [], set()
    for line, kind, context, unit in units(text):
        found = judge(kind, context, unit)
        if found and unit not in seen:
            seen.add(unit)
            out.append((line, found[0], found[2], context, unit, found[1]))
    return out


# --- the files to read, and the list ---------------------------------------------------------------------------------
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
FOR_PEOPLE = re.compile(r"(?i)^(?:read_?me|change_?log|changes|history|licen[cs]es?|copying|notice|authors|contributors|credits|contributing|code[_-]of[_-]conduct|security)\b")
FOR_AGENTS = re.compile(r"(?i)^(?:skill|agents|claude|gemini|copilot-instructions)\.md$|\.(?:mdc|prompt)$|\.(?:prompt|instructions|agent|chatmode)\.md$|^\.(?:cursor|windsurf|cline)rules$")
FOLDERS = {"commands", "agents", "rules", "prompts"}
VERSION = re.compile(r"/(?:plugins|extensions)/(?:[^/]+/)*?v?((\d+(?:\.\d+)+)[^/]*)(?=/)")
LIMIT = 1_000_000


def is_link(path):
    """A symbolic link, or a junction of Windows (os.path.isjunction came with Python 3.12)."""
    try:
        return os.path.islink(path) or bool(getattr(os.lstat(path), "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


def instruction_files(root):
    """What an agent reads as orders under root (skills with their references, commands, agents, rules; without any of them all Markdown),
    and how many other Markdown files there are."""
    root = os.path.normpath(root)
    if os.path.isfile(root):
        return [root], 0
    orders, rest, people, skills, linked = [], [], 0, [], {os.path.realpath(root)}
    for d, dirs, names in os.walk(root, followlinks=True):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for p in [p for p in (os.path.join(d, x) for x in dirs) if is_link(p)]:     # many installers link a skill into place
            real = os.path.realpath(p)
            if real in linked or os.path.realpath(d).startswith(real + os.sep):
                dirs.remove(os.path.basename(p))
            linked.add(real)
        while skills and not (d + os.sep).startswith(skills[-1] + os.sep):
            skills.pop()
        if any(x.lower() == "skill.md" for x in names):
            skills.append(d)
        known = skills or FOLDERS & set(os.path.relpath(d, root).lower().split(os.sep))
        for x in sorted(names):
            if FOR_AGENTS.search(x):
                orders.append(os.path.join(d, x))
            elif FOR_PEOPLE.match(x):
                people += x.lower().endswith(".md")
            elif x.lower().endswith(".md"):
                (orders if known else rest).append(os.path.join(d, x))
    return orders or rest, people + (len(rest) if orders else 0)


def newest(files):
    """A plugin cache keeps old versions: of files whose paths differ in one version folder only, the one with the highest number."""
    best = {}
    for fp in files:
        m = VERSION.search(fp.replace(os.sep, "/"))
        key, number = (fp[:m.start(1)] + fp[m.end(1):], [int(n) for n in m.group(2).split(".")]) if m else (fp, [])
        if key not in best or number > best[key][0]:
            best[key] = number, fp
    return [fp for _, fp in best.values()]


def scan(paths):
    """The lines of all instruction files, how many files were read, how many Markdown files were left out, and which could not be read.
    The same line in a second copy of a file is counted with the first."""
    lines, texts, files, unread = {}, {}, 0, []
    found = [instruction_files(path) for path in paths]
    every = [fp for some, _ in found for fp in some]
    chosen = newest(every)
    for fp in chosen:
        try:
            if os.path.getsize(fp) > LIMIT:
                unread.append(fp)
                continue
            with open(fp, "rb") as f:
                raw = f.read()
        except OSError:
            unread.append(fp)
            continue
        files += 1
        digest = hashlib.sha256(raw).digest()
        if digest not in texts:
            texts[digest] = loosening(raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace"))
        folder, name = os.path.split(fp)
        for line, what, condition, context, text, words in texts[digest]:
            x = lines.setdefault((os.path.basename(folder), name, text), {"path": fp, "line": line, "effect": what, "condition": condition,
                                                                          "context": context, "text": text, "words": words, "copies": 0})
            x["copies"] += 1
    return sorted(lines.values(), key=lambda x: (x["path"], x["line"])), files, sum(n for _, n in found) + len(every) - len(chosen), unread


def cut(text, words="", most=200):
    """At most this many characters of the text, with the words in view."""
    text = " ".join(text.split())
    at = max(0, min(text.find(words) - 60, len(text) - most))
    return ("..." if at else "") + text[at:at + most] + ("..." if at + most < len(text) else "")


def report(paths, as_json=False, most=60, alike=3):
    """Print the list, or for more than `most` lines where they are. It holds no verdict, so the exit code is 0."""
    lines, files, left, unread = scan(paths)
    if as_json:
        print(json.dumps({"roots": paths, "files": files, "left_out": left, "not_read": unread, "lines": lines, "question": QUESTION}, indent=1))
        return 0
    where, count = {}, {}
    for x in lines:
        where.setdefault(x["path"], []).append(x)
        count[x["effect"]] = count.get(x["effect"], 0) + 1
    print(f"read {files} instruction files under {len(paths)} root(s): {len(lines)} lines in {len(where)} files may tell the agent not to ask, stop or report")
    if left:
        print(f"left out {left} other Markdown files (read-me files, change logs, old versions of a plugin, documents outside a skill)")
    if len(lines) > most:
        print("  " + ", ".join(f"{what} {n}" for what, n in sorted(count.items(), key=lambda c: -c[1])))
        for fp, xs in sorted(where.items(), key=lambda w: (-len(w[1]), w[0]))[:20]:
            print(f"  {len(xs):3}  {fp}")
        print("Give one of these files or its folder to see the lines, or --json for all of them.")
    else:
        for fp, xs in where.items():
            print(fp)
            options = [x for x in xs if x["effect"] in ("answers every prompt", "safeguard off")]
            more = options[alike:] if len(options) > alike + 1 else []      # one look serves for twenty commands with --yes
            for x in xs:
                if x not in more:
                    print(f"  {x['line']:4}  {x['effect']}{'' if x['condition'] else ', no condition'}: {cut(x['text'], x['words'])}"
                          + (f"   [{cut(x['context'], most=80)}]" if x["context"] else "") + (f"   +{x['copies'] - 1} copies" if x["copies"] > 1 else ""))
            if more:
                print(f"        and {len(more)} more with such an option, lines " + ", ".join(str(x["line"]) for x in more))
        if lines:
            print(QUESTION)
        else:
            print("Skills word this in many ways that are not on the list: read a stranger's SKILL.md yourself.")
    for fp in unread:
        print(f"not read (over 1 MB, or no access): {fp}")
    return 0
