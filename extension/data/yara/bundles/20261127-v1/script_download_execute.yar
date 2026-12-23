rule Olta_Script_Download_Execute : structural script
{
    meta:
        author = "OltaAvcisi"
        description = "Windows script combines HTTP, binary save and process execution primitives"
        confidence = "medium"
        license = "MIT"
    strings:
        $http_a = "MSXML2.XMLHTTP" ascii wide nocase
        $http_b = "WinHttp.WinHttpRequest" ascii wide nocase
        $stream = "ADODB.Stream" ascii wide nocase
        $save = "SaveToFile" ascii wide nocase
        $shell = "WScript.Shell" ascii wide nocase
        $run = /\.(Run|Exec)[ \t]*\(/ ascii wide nocase
    condition:
        filesize < 4MB and 1 of ($http_*) and all of ($stream, $save, $shell, $run)
}
