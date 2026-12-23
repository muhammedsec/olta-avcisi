// Structural evidence only. Also possible in legitimate management scripts.
rule Olta_Script_Encoded_Persistence : structural script
{
    meta:
        author = "OltaAvcisi"
        description = "Encoded string reconstruction with filesystem and scheduled-task persistence primitives"
        confidence = "medium"
        license = "MIT"
    strings:
        $decode = "fromCharCode" ascii wide
        $env = "ExpandEnvironmentStrings" ascii wide nocase
        $copy = "CopyFile" ascii wide nocase
        $file = "CreateTextFile" ascii wide nocase
        $task_a = "schtasks" ascii wide nocase
        $task_b = " /xml " ascii wide nocase
        $run = ".Run(" ascii wide nocase
    condition:
        filesize < 4MB and all of ($decode, $env, $copy, $file, $run) and 1 of ($task_*)
}
