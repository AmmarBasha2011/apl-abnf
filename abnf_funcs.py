"""مولّد تلقائياً — مكتبة abnf لـ APL.

مكتبة abnf للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية abnf، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

ABNF_FUNCS = {
    "ابنف_جرامارس_رفك_2616_رول": "abnf.grammars.rfc2616.Rule",
    "ابنف_جرامارس_رفك_3339_رول": "abnf.grammars.rfc3339.Rule",
    "ابنف_جرامارس_رفك_3629_رول": "abnf.grammars.rfc3629.Rule",
    "ابنف_جرامارس_رفك_3986_رول": "abnf.grammars.rfc3986.Rule",
    "ابنف_جرامارس_رفك_3987_رول": "abnf.grammars.rfc3987.Rule",
    "ابنف_جرامارس_رفك_4647_رول": "abnf.grammars.rfc4647.Rule",
    "ابنف_جرامارس_رفك_5234_رول": "abnf.grammars.rfc5234.Rule",
    "ابنف_جرامارس_رفك_5322_رول": "abnf.grammars.rfc5322.Rule",
    "ابنف_جرامارس_رفك_5646_رول": "abnf.grammars.rfc5646.Rule",
    "ابنف_جرامارس_رفك_5987_رول": "abnf.grammars.rfc5987.Rule",
    "ابنف_جرامارس_رفك_6265_رول": "abnf.grammars.rfc6265.Rule",
    "ابنف_جرامارس_رفك_6265_لوكال_رول": "abnf.grammars.rfc6265.LocalRule",
    "ابنف_جرامارس_رفك_6266_رول": "abnf.grammars.rfc6266.Rule",
    "ابنف_جرامارس_رفك_6797_رول": "abnf.grammars.rfc6797.Rule",
    "ابنف_جرامارس_رفك_7230_رول": "abnf.grammars.rfc7230.Rule",
    "ابنف_جرامارس_رفك_7231_رول": "abnf.grammars.rfc7231.Rule",
    "ابنف_جرامارس_رفك_7232_رول": "abnf.grammars.rfc7232.Rule",
    "ابنف_جرامارس_رفك_7233_رول": "abnf.grammars.rfc7233.Rule",
    "ابنف_جرامارس_رفك_7234_رول": "abnf.grammars.rfc7234.Rule",
    "ابنف_جرامارس_رفك_7235_رول": "abnf.grammars.rfc7235.Rule",
    "ابنف_جرامارس_رفك_7239_رول": "abnf.grammars.rfc7239.Rule",
    "ابنف_جرامارس_رفك_7240_رول": "abnf.grammars.rfc7240.Rule",
    "ابنف_جرامارس_رفك_7405_رول": "abnf.grammars.rfc7405.Rule",
    "ابنف_جرامارس_رفك_7489_رول": "abnf.grammars.rfc7489.Rule",
    "ابنف_جرامارس_رفك_7838_رول": "abnf.grammars.rfc7838.Rule",
    "ابنف_جرامارس_رفك_8187_رول": "abnf.grammars.rfc8187.Rule",
    "ابنف_جرامارس_رفك_8288_رول": "abnf.grammars.rfc8288.Rule",
    "ابنف_جرامارس_رفك_9051_رول": "abnf.grammars.rfc9051.Rule",
    "ابنف_جرامارس_رفك_9110_رول": "abnf.grammars.rfc9110.Rule",
    "ابنف_جرامارس_رفك_9111_رول": "abnf.grammars.rfc9111.Rule",
    "ابنف_جرامارس_رفك_9116_رول": "abnf.grammars.rfc9116.Rule",
    "ابنف_جرامارس_رفك_9651_باراميتيرس": "abnf.grammars.rfc9651.Parameters",
    "ابنف_جرامارس_رفك_9651_بارس_ديكتيوناري": "abnf.grammars.rfc9651.parse_dictionary",
    "ابنف_جرامارس_رفك_9651_بارس_عنصر": "abnf.grammars.rfc9651.parse_item",
    "ابنف_جرامارس_رفك_9651_بارس_قائمة": "abnf.grammars.rfc9651.parse_list",
    "ابنف_جرامارس_رفك_9651_تاريخ": "abnf.grammars.rfc9651.Date",
    "ابنف_جرامارس_رفك_9651_توكين": "abnf.grammars.rfc9651.Token",
    "ابنف_جرامارس_رفك_9651_ديسبلي_نص": "abnf.grammars.rfc9651.DisplayString",
    "ابنف_جرامارس_رفك_9651_ديسيمال": "abnf.grammars.rfc9651.Decimal",
    "ابنف_جرامارس_رفك_9651_ديكتيوناري": "abnf.grammars.rfc9651.Dictionary",
    "ابنف_جرامارس_رفك_9651_رول": "abnf.grammars.rfc9651.Rule",
    "ابنف_جرامارس_رفك_9651_ستروكتوريد_فيلد_خطأ": "abnf.grammars.rfc9651.StructuredFieldError",
    "ابنف_جرامارس_رفك_9651_عنصر": "abnf.grammars.rfc9651.Item",
    "ابنف_جرامارس_رفك_9651_قائمة": "abnf.grammars.rfc9651.List",
    "ابنف_جرامارس_رفك_9651_نص": "abnf.grammars.rfc9651.String",
    "ابنف_جرامارس_رفك_9651_ينتيجير": "abnf.grammars.rfc9651.Integer",
    "ابنف_جرامارس_رفك_9651_ينير_قائمة": "abnf.grammars.rfc9651.InnerList",
    "ابنف_جرامارس_كورس_رول": "abnf.grammars.cors.Rule",
    "ابنف_جرامارس_ميسك_حمّل_جرامار_روليس": "abnf.grammars.misc.load_grammar_rules",
    "ابنف_جرامارس_ميسك_حمّل_جرامار_روليليست": "abnf.grammars.misc.load_grammar_rulelist",
}

ABNF_CONSTS = {
}

IMPORT_MODULES = ['abnf', 'abnf.grammars.cors', 'abnf.grammars.misc', 'abnf.grammars.rfc2616', 'abnf.grammars.rfc3339', 'abnf.grammars.rfc3629', 'abnf.grammars.rfc3986', 'abnf.grammars.rfc3987', 'abnf.grammars.rfc4647', 'abnf.grammars.rfc5234', 'abnf.grammars.rfc5322', 'abnf.grammars.rfc5646', 'abnf.grammars.rfc5987', 'abnf.grammars.rfc6265', 'abnf.grammars.rfc6266', 'abnf.grammars.rfc6797', 'abnf.grammars.rfc7230', 'abnf.grammars.rfc7231', 'abnf.grammars.rfc7232', 'abnf.grammars.rfc7233', 'abnf.grammars.rfc7234', 'abnf.grammars.rfc7235', 'abnf.grammars.rfc7239', 'abnf.grammars.rfc7240', 'abnf.grammars.rfc7405', 'abnf.grammars.rfc7489', 'abnf.grammars.rfc7838', 'abnf.grammars.rfc8187', 'abnf.grammars.rfc8288', 'abnf.grammars.rfc9051', 'abnf.grammars.rfc9110', 'abnf.grammars.rfc9111', 'abnf.grammars.rfc9116', 'abnf.grammars.rfc9651']
IMPORT_CHECK = r"(?<![\w.])(?:abnf)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

ABNF_HELP = [
    "# abnf - مكتبة abnf للغة APL",
]

_ABNF_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _abnf_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in ABNF_CONSTS:
        return ABNF_CONSTS[word]
    if word in ABNF_FUNCS:
        return ABNF_FUNCS[word] + (open_paren or "")
    return match.group(0)


def ABNF_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _ABNF_TOKEN.sub(_abnf_replace, text)
