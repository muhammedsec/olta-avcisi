rule Olta_Office_DDE_Command : structural document
{
    meta:
        author = "OltaAvcisi"
        description = "Office field data combines DDE command and Windows command interpreter"
        confidence = "medium"
        license = "MIT"
    strings:
        $office_a = "<w:instrText" ascii wide
        $office_b = "\\fldinst" ascii wide
        $dde = "DDEAUTO" ascii wide nocase
        $cmd_a = "cmd.exe" ascii wide nocase
        $cmd_b = "powershell" ascii wide nocase
        $cmd_c = "mshta" ascii wide nocase
    condition:
        filesize < 4MB and 1 of ($office_*) and $dde and 1 of ($cmd_*)
}
