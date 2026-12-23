rule Olta_Office_External_Template : structural document
{
    meta:
        author = "OltaAvcisi"
        description = "Extracted Office relationship references an external HTTP attached template"
        confidence = "low"
        license = "MIT"
    strings:
        $rel = "http://schemas.openxmlformats.org/package/2006/relationships" ascii wide
        $type = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" ascii wide
        $external = /TargetMode[ \t]*=[ \t]*["']External["']/ ascii wide nocase
        $target = /Target[ \t]*=[ \t]*["']https?:\/\// ascii wide nocase
    condition:
        filesize < 2MB and all of them
}
