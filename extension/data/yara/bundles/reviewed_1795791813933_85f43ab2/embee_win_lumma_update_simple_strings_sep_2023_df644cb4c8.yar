// Source: https://raw.githubusercontent.com/embee-research/Yara-detection-rules/ac56d6f6fd2a30c8cb6e5c0455d6519210a8b0f4/Rules/win_lumma_updated_sep_2023.yar
// License: DRL-1.1; author: Matthew @ Embee_Research
// Transformation: standalone extraction; original rule body and preamble retained.

rule win_lumma_update_simple_strings_sep_2023
{
	meta:
		author = "Matthew @ Embee_Research"
		created = "2023/09/13"
		description = ""
		sha_256 = "898a2bdbbb33ccd63b038c67d217554a668a52e9642874bd0f57e08153e6e5be"
		
	strings:
		
		$s1 = "Do you want to run a malware ?" wide
		$s2 = "c2sock" wide
		$s3 = "TeslaBrowser/5" wide
		$s4 = "Crypt build to disable this message" wide

	condition:
		uint16(0) == 0x5a4d
		and
		filesize < 5000KB
		and
		(all of ($s*))



}
