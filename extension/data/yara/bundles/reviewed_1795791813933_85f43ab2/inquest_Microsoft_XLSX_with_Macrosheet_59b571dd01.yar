// Source: https://raw.githubusercontent.com/InQuest/yara-rules/922e6a8a24027152935b1a1ec8f07912a57dbf2b/Microsoft_XLSX_with_Macrosheet.rule
// License: MIT; author: InQuest Labs
// Transformation: standalone extraction; original rule body and preamble retained.

rule Microsoft_XLSX_with_Macrosheet
{
    meta:
        Author      = "InQuest Labs"
        URL         = "https://inquest.net/blog/2020/05/06/ZLoader-4.0-Macrosheets-Evolution"
        Description = "Basic hunt rule for XLS* with macrosheets." 

    strings:
        $magic_xlsx  = /^\x50\x4B\x03\x04/
        $anchor_xlsx = /xl\/macrosheets\/[a-zA-Z0-9_-]+\.xmlPK/

    condition:
        $magic_xlsx at 0 and $anchor_xlsx
}
