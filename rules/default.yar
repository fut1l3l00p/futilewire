// Built-in default offline traffic forensics YARA rules for futilewire.
// Intended for trusted local scanning via `--features yara` (yara-x >= 1.19, zero protoc).

rule Futilewire_Php_Webshell_Eval
{
    meta:
        description = "PHP eval/assert base64_decode or obfuscated Webshell pattern"
        severity = "high"
    strings:
        $a1 = "eval(base64_decode(" nocase
        $a2 = "assert(base64_decode(" nocase
        $a3 = "eval(gzinflate(" nocase
        $a4 = "@error_reporting(0)" nocase
        $a5 = "$_POST[" nocase
        $a6 = "$_REQUEST[" nocase
    condition:
        $a1 or $a2 or $a3 or ($a4 and ($a5 or $a6))
}

rule Futilewire_Jsp_Webshell_ClassLoader
{
    meta:
        description = "JSP/Java reflective ClassLoader or runtime exec Webshell marker"
        severity = "high"
    strings:
        $j1 = "Runtime.getRuntime().exec(" nocase
        $j2 = "ProcessBuilder(" nocase
        $j3 = "defineClass(" nocase
        $j4 = "javax.crypto.Cipher" nocase
    condition:
        ($j1 or $j2) or ($j3 and $j4)
}

rule Futilewire_Embedded_Executable_Payload
{
    meta:
        description = "Embedded PE/ELF magic bytes after offset 0 inside non-executable or polyglot artifacts"
        severity = "medium"
    strings:
        $pe = { 4D 5A 90 00 }
        $elf = { 7F 45 4C 46 }
    condition:
        (for any i in (1..#pe) : (@pe[i] > 0)) or (for any i in (1..#elf) : (@elf[i] > 0))
}
