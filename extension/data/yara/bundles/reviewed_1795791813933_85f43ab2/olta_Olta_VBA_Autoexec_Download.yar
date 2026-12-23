rule Olta_VBA_Autoexec_Download : structural document macro
{
    meta:
        author = "OltaAvcisi"
        description = "Extracted VBA text has auto-execution, network download and shell primitives"
        confidence = "medium"
        license = "MIT"
    strings:
        $auto_a = "AutoOpen" ascii wide nocase
        $auto_b = "Document_Open" ascii wide nocase
        $auto_c = "Workbook_Open" ascii wide nocase
        $net_a = "URLDownloadToFile" ascii wide nocase
        $net_b = "MSXML2.XMLHTTP" ascii wide nocase
        $shell_a = "WScript.Shell" ascii wide nocase
        $shell_b = /Shell[ \t]*\(/ ascii wide nocase
    condition:
        filesize < 4MB and 1 of ($auto_*) and 1 of ($net_*) and 1 of ($shell_*)
}
