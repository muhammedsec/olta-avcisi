rule Olta_PDF_Script_Launch : structural document pdf
{
    meta:
        author = "OltaAvcisi"
        description = "PDF combines automatic action, embedded JavaScript and process-launch primitives"
        confidence = "medium"
        license = "MIT"
    strings:
        $pdf = "%PDF-" ascii
        $action_a = "/OpenAction" ascii
        $action_b = "/AA" ascii fullword
        $js_a = "/JavaScript" ascii
        $js_b = "/JS" ascii fullword
        $launch_a = "/Launch" ascii
        $launch_b = "app.launchURL" ascii
    condition:
        filesize < 16MB and $pdf at 0 and 1 of ($action_*) and 1 of ($js_*) and 1 of ($launch_*)
}
