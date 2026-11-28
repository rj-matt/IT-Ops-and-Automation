<#
.SYNOPSIS
    Reads every active toolkit script (without running it) and writes the raw script catalog
    that the Automation Hub portal is built from.

.DESCRIPTION
    Development tool, never copied to client machines (tools/ is not in the release package).

    Active scripts are the tracked .ps1 and .sh files that start a toolkit run
    (Initialize-MSPRun -CheckId ... or msp_init ...), outside _archive/, tests/, tools/, portal/
    and endpoint-systems/utilities/.

    PowerShell scripts are read with PowerShell's own parser (the AST): comment-based help,
    the .NOTES fields, the param() block (types, defaults, Mandatory, parameter sets, ValidateSet,
    ValidatePattern, aliases), SupportsShouldProcess, #Requires, the catalog ID and risk level
    given to Initialize-MSPRun, and number ranges given to Test-MSPParameterRange. Nothing is
    dot-sourced, imported or run, and Get-Help is not used (it would load the script).

    Bash scripts are read as text: the header description, Usage, Options (flag, argument,
    description, "(N-M, default D)"), Examples and the same fields as .NOTES, plus the msp_init
    call. Values taken from help text are marked Source = 'help-text'.

    Problems never stop the export: each one is a warning (file + message) in the output, so the
    portal build can print it and show it on its catalog health page.

.PARAMETER Root
    Repository root. Default: the parent of this script's folder.

.PARAMETER OutputPath
    File to write (JSON). Default: portal/catalog/.generated/raw-catalog.json under Root.

.EXAMPLE
    pwsh -NoProfile -File tools/Export-PortalCatalog.ps1

.NOTES
    Purpose       : Build-time metadata extraction for the Automation Hub portal.
    Scope         : Repository files only. No network traffic. Runs no toolkit script.
    Risk Level    : Safe -- writes one JSON file.
    Prerequisites : PowerShell 7 | git (for the list of tracked files; falls back to a folder walk)
    Version       : 1.1.0
#>
#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$Root,
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$Root = (Resolve-Path -LiteralPath $Root).Path
if (-not $OutputPath) { $OutputPath = Join-Path $Root 'portal/catalog/.generated/raw-catalog.json' }

$script:Warnings = [System.Collections.Generic.List[object]]::new()
function Add-CatalogWarning {
    param([string]$File, [string]$Message)
    $script:Warnings.Add([ordered]@{ file = $File; message = $Message })
}

# --- File discovery ------------------------------------------------------------------------
$excludedTop = @('_archive', 'tests', 'tools', 'portal', 'docs', '.github', 'dist')
function Get-TrackedFile {
    $list = $null
    try {
        $list = @(& git -C $Root ls-files 2>$null)
        if ($LASTEXITCODE -ne 0) { $list = $null }
    }
    catch { $list = $null }
    if ($null -eq $list) {
        Add-CatalogWarning -File '' -Message 'git ls-files failed; walked the folder instead (untracked files may be included).'
        $list = @(Get-ChildItem -LiteralPath $Root -Recurse -File | ForEach-Object {
                [System.IO.Path]::GetRelativePath($Root, $_.FullName) -replace '\\', '/'
            })
    }
    return $list
}

$candidates = @(Get-TrackedFile | Where-Object {
        ($_ -match '\.(ps1|sh)$') -and
        ($excludedTop -notcontains (($_ -split '/')[0])) -and
        ($_ -notlike 'endpoint-systems/utilities/*')
    } | Sort-Object)

# --- Shared text helpers -------------------------------------------------------------------
function ConvertFrom-NoteBlock {
    <# "Key : value" fields with indented continuation lines (.NOTES, or the bash header). #>
    param([string[]]$Lines)
    $fields = [ordered]@{}
    $current = $null
    foreach ($raw in $Lines) {
        $line = $raw.TrimEnd()
        if ($line -match '^\s*([A-Z][A-Za-z /]{1,24}?)\s*:\s+(.*)$' -and $line -notmatch '^\s{6,}') {
            $current = $Matches[1].Trim()
            $fields[$current] = $Matches[2].Trim()
        }
        elseif ($current -and $line.Trim()) {
            $fields[$current] = ('{0} {1}' -f $fields[$current], $line.Trim())
        }
        elseif (-not $line.Trim()) { $current = $null }
    }
    return $fields
}

function Get-GeneratedRegion {
    param([string[]]$Lines)
    $start = $null; $end = $null
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        if ($null -eq $start -and $Lines[$i] -match '^#region MSPToolkit \(generated\)') { $start = $i + 1 }
        elseif ($null -ne $start -and $Lines[$i] -match '^#endregion MSPToolkit \(generated\)') { $end = $i + 1; break }
    }
    if ($null -ne $start -and $null -ne $end) { return [ordered]@{ startLine = $start; endLine = $end } }
    return $null
}

function Get-RangeFromText {
    <# "(10-600, default 60)" or "1-32 (default 32)" in help text. #>
    param([string]$Text)
    $r = [ordered]@{}
    if ($Text -match '\b(\d+)\s*-\s*(\d+)\b') { $r.min = [int]$Matches[1]; $r.max = [int]$Matches[2] }
    if ($Text -match '\bdefault[:\s]+([^\s,;)]+)') { $r.default = $Matches[1].TrimEnd('.') }
    return $r
}

function Get-RequirementFromText {
    <# "With -ScanLan: ..." / "RMM mode only: ..." at the start of a parameter's help. #>
    param([string]$Text)
    $req = @()
    if ($Text -match '^With (--?[A-Za-z][A-Za-z0-9-]*)\b') { $req += $Matches[1].TrimStart('-') }
    if ($Text -match '^RMM mode only') { $req += 'rmm' }
    return $req
}

function Get-ExclusionFromText {
    <# "Cannot be combined with -A or -B" / "--a or --b". Returns parameter names without dashes. #>
    param([string]$Text)
    if ($Text -match '(?i)cannot be combined with ([^.]+)') {
        return @([regex]::Matches($Matches[1], '--?([A-Za-z][A-Za-z0-9-]*)') | ForEach-Object { $_.Groups[1].Value })
    }
    return @()
}

# --- PowerShell ------------------------------------------------------------------------------
function Get-AstConstant {
    param($Ast)
    if ($null -eq $Ast) { return $null }
    if ($Ast -is [System.Management.Automation.Language.ConstantExpressionAst]) { return $Ast.Value }
    if ($Ast -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $Ast.Value }
    return $null
}

function Get-DefaultValue {
    param($Ast)
    if ($null -eq $Ast) { return $null }
    $c = Get-AstConstant $Ast
    if ($null -ne $c) { return [ordered]@{ value = $c; text = $Ast.Extent.Text; static = $true } }
    if ($Ast -is [System.Management.Automation.Language.ArrayExpressionAst]) {
        $items = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
        $elements = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpressionAst] -and $n -isnot [System.Management.Automation.Language.ArrayExpressionAst] -and $n -isnot [System.Management.Automation.Language.ArrayLiteralAst] -and $n -isnot [System.Management.Automation.Language.StringConstantExpressionAst] }, $true))
        if ($elements.Count -eq 0) { return [ordered]@{ value = $items; text = $Ast.Extent.Text; static = $true } }
    }
    return [ordered]@{ value = $null; text = $Ast.Extent.Text; static = $false }
}

function Find-AstCommand {
    param($Ast, [string]$Name)
    $all = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
    return @($all | Where-Object { $_.GetCommandName() -eq $Name })
}

function Get-NamedArgument {
    <# Value element after -Name in a command (or the -Name:value argument). #>
    param($Command, [string]$Name)
    $el = $Command.CommandElements
    for ($i = 0; $i -lt $el.Count; $i++) {
        if ($el[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $el[$i].ParameterName -eq $Name) {
            if ($el[$i].Argument) { return $el[$i].Argument }
            if ($i + 1 -lt $el.Count) { return $el[$i + 1] }
        }
    }
    return $null
}

function Read-PowerShellScript {
    param([string]$Rel)
    $path = Join-Path $Root $Rel
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    foreach ($e in @($errors)) { Add-CatalogWarning -File $Rel -Message ('parse error line {0}: {1}' -f $e.Extent.StartLineNumber, $e.Message) }

    $scriptText = [System.IO.File]::ReadAllText($path)
    $init = @(Find-AstCommand $ast 'Initialize-MSPRun')
    if ($init.Count -eq 0) { return $null }
    $checkId = Get-AstConstant (Get-NamedArgument $init[0] 'CheckId')
    $runRisk = Get-AstConstant (Get-NamedArgument $init[0] 'RiskLevel')
    $runName = Get-AstConstant (Get-NamedArgument $init[0] 'ScriptName')
    $runTitle = Get-AstConstant (Get-NamedArgument $init[0] 'Title')

    $codeVersion = $null
    $assign = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$ScriptVersion' }, $false))
    if ($assign.Count -gt 0) {
        $v = @($assign[0].Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true))
        if ($v.Count -gt 0) { $codeVersion = $v[0].Value }
    }

    $help = $ast.GetHelpContent()
    $notes = [ordered]@{}
    $paramHelp = @{}
    $synopsis = $null; $description = $null; $examples = @()
    if ($help) {
        $synopsis = ($help.Synopsis -replace '\s+', ' ').Trim()
        $description = $help.Description
        if ($help.Notes) { $notes = ConvertFrom-NoteBlock ($help.Notes -split "`r?`n") }
        foreach ($k in $help.Parameters.Keys) { $paramHelp[$k.ToUpperInvariant()] = ($help.Parameters[$k] -replace '\s+', ' ').Trim() }
        $examples = @($help.Examples | ForEach-Object { $_.Trim() })
    }
    else {
        # PowerShell discards the whole help block when a line inside it starts with "." followed
        # by a word that is not a help keyword (for example a wrapped line beginning ".old").
        # Get-Help then shows nothing. Read the block directly and say why.
        $first = @($tokens | Where-Object { $_.Kind -eq 'Comment' -and $_.Text.StartsWith('<#') } | Select-Object -First 1)
        if ($first.Count -gt 0 -and $first[0].Text.StartsWith('<#')) {
            $body = $first[0].Text.Substring(2)
            if ($body.EndsWith('#>')) { $body = $body.Substring(0, $body.Length - 2) }
            # PowerShell reads any line that starts with "." and a word as a help keyword, even
            # when indented: an unknown word, or a second .NOTES, discards the whole block.
            $bad = @(($body -split "`r?`n") | Where-Object { $_ -match '^\s+\.[A-Za-z]+\b' -or ($_ -match '^\.([A-Za-z]+)\b' -and $Matches[1] -notmatch '^(SYNOPSIS|DESCRIPTION|PARAMETER|EXAMPLE|INPUTS|OUTPUTS|NOTES|LINK|COMPONENT|ROLE|FUNCTIONALITY|FORWARDHELPTARGETNAME|FORWARDHELPCATEGORY|REMOTEHELPRUNSPACE|EXTERNALHELP)$') })
            $before = $scriptText.Substring(0, [Math]::Max(0, $scriptText.IndexOf('<#'))).Trim([char]0xFEFF, ' ', "`r", "`n", "`t")
            $why = $(if ($bad.Count -gt 0) { ('a help line starts with "{0}", which PowerShell reads as a help keyword' -f $bad[0].Trim().Split(' ')[0]) }
                elseif ($before) { ('"{0}" comes before the help block; the help must come first' -f ($before -split "`n")[0].Trim()) }
                else { 'PowerShell did not accept the help block' })
            Add-CatalogWarning -File $Rel -Message ('Get-Help shows no help for this script: {0}. Read from the comment block instead.' -f $why)
            $sectionsPs = [ordered]@{}; $key = $null
            foreach ($l in ($body -split "`r?`n")) {
                if ($l -match '^\.(SYNOPSIS|DESCRIPTION|PARAMETER|EXAMPLE|NOTES)\s*(\S*)') {
                    $key = $Matches[1] + $(if ($Matches[2]) { ' ' + $Matches[2] } else { '' })
                    if ($Matches[1] -eq 'EXAMPLE') { $key = 'EXAMPLE ' + @($sectionsPs.Keys | Where-Object { $_ -like 'EXAMPLE*' }).Count }
                    $sectionsPs[$key] = @(); continue
                }
                if ($key) { $sectionsPs[$key] += $l }
            }
            $joined = { param($k) if ($sectionsPs.Contains($k)) { (($sectionsPs[$k] -join "`n").Trim()) } else { $null } }
            $synopsis = ((& $joined 'SYNOPSIS') -replace '\s+', ' ')
            $description = (& $joined 'DESCRIPTION')
            if ($sectionsPs.Contains('NOTES')) { $notes = ConvertFrom-NoteBlock $sectionsPs['NOTES'] }
            foreach ($k in $sectionsPs.Keys) {
                if ($k -like 'PARAMETER *') { $paramHelp[$k.Substring(10).ToUpperInvariant()] = ((($sectionsPs[$k] -join ' ') -replace '\s+', ' ').Trim()) }
                if ($k -like 'EXAMPLE*') { $examples += (($sectionsPs[$k] -join "`n").Trim()) }
            }
        }
        else { Add-CatalogWarning -File $Rel -Message 'no comment-based help' }
    }

    # CmdletBinding
    $supportsShouldProcess = $false; $defaultSet = $null
    if ($ast.ParamBlock) {
        foreach ($a in $ast.ParamBlock.Attributes) {
            if ($a.TypeName.Name -eq 'CmdletBinding') {
                foreach ($na in $a.NamedArguments) {
                    if ($na.ArgumentName -eq 'SupportsShouldProcess') { $supportsShouldProcess = $na.ExpressionOmitted -or [bool](Get-AstConstant $na.Argument) -or $na.Argument.Extent.Text -eq '$true' }
                    if ($na.ArgumentName -eq 'DefaultParameterSetName') { $defaultSet = Get-AstConstant $na.Argument }
                }
            }
        }
    }

    # Ranges checked in the body
    $ranges = @{}
    foreach ($cmd in (Find-AstCommand $ast 'Test-MSPParameterRange')) {
        $arg = Get-NamedArgument $cmd 'Range'
        if ($null -eq $arg) { continue }
        foreach ($ht in @($arg.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true))) {
            foreach ($kv in $ht.KeyValuePairs) {
                $key = Get-AstConstant $kv.Item1
                $nums = @($kv.Item2.FindAll({ param($n) $n -is [System.Management.Automation.Language.ConstantExpressionAst] -and $n.Value -is [int] }, $true) | ForEach-Object { $_.Value })
                if ($key -and $nums.Count -eq 2) { $ranges[[string]$key] = @($nums[0], $nums[1]) }
                else { Add-CatalogWarning -File $Rel -Message ('Test-MSPParameterRange entry not understood: {0}' -f $kv.Item1.Extent.Text) }
            }
        }
    }

    $params = @()
    if ($ast.ParamBlock) {
        foreach ($p in $ast.ParamBlock.Parameters) {
            $name = $p.Name.VariablePath.UserPath
            $type = 'object'
            $mandatorySets = @(); $optionalSets = @(); $validateSet = $null; $pattern = $null; $aliases = @(); $notEmpty = $false; $isMandatoryAll = $false
            foreach ($a in $p.Attributes) {
                if ($a -is [System.Management.Automation.Language.TypeConstraintAst]) { $type = $a.TypeName.FullName; continue }
                switch ($a.TypeName.Name) {
                    'Parameter' {
                        $mand = $false; $set = $null
                        foreach ($na in $a.NamedArguments) {
                            if ($na.ArgumentName -eq 'Mandatory') { $mand = $na.ExpressionOmitted -or ($na.Argument.Extent.Text -eq '$true') }
                            if ($na.ArgumentName -eq 'ParameterSetName') { $set = Get-AstConstant $na.Argument }
                        }
                        if ($set) { if ($mand) { $mandatorySets += $set } else { $optionalSets += $set } }
                        elseif ($mand) { $isMandatoryAll = $true }
                    }
                    'ValidateSet' { $validateSet = @($a.PositionalArguments | ForEach-Object { Get-AstConstant $_ }) }
                    'ValidatePattern' { $pattern = Get-AstConstant $a.PositionalArguments[0] }
                    'Alias' { $aliases += @($a.PositionalArguments | ForEach-Object { Get-AstConstant $_ }) }
                    'ValidateNotNullOrEmpty' { $notEmpty = $true }
                    'ValidateRange' { $ranges[$name] = @($a.PositionalArguments | ForEach-Object { Get-AstConstant $_ }) }
                }
            }
            $kind = switch -Regex ($type) {
                '^(switch|System\.Management\.Automation\.SwitchParameter)$' { 'switch'; break }
                '^(bool|System\.Boolean)$' { 'bool'; break }
                '^(int|long|System\.Int32|System\.Int64)$' { 'int'; break }
                '\[\]$' { 'array'; break }
                '^(string|System\.String)$' { 'string'; break }
                default { 'string' }
            }
            $h = $paramHelp[$name.ToUpperInvariant()]
            if (-not $h) { Add-CatalogWarning -File $Rel -Message ('parameter -{0} has no .PARAMETER help' -f $name) }
            $entry = [ordered]@{
                name          = $name
                flag          = '-' + $name
                kind          = $kind
                type          = $type
                default       = (Get-DefaultValue $p.DefaultValue)
                mandatory     = $isMandatoryAll
                mandatoryIn   = $mandatorySets
                optionalIn    = $optionalSets
                validateSet   = $validateSet
                pattern       = $pattern
                notEmpty      = $notEmpty
                aliases       = $aliases
                range         = $(if ($ranges.ContainsKey($name)) { [ordered]@{ min = $ranges[$name][0]; max = $ranges[$name][1] } } else { $null })
                excludes      = @(Get-ExclusionFromText $h)
                requires      = @(Get-RequirementFromText $h)
                # "powershell.exe -File" passes "-Name a,b" as ONE string; only parameters the
                # script splits on commas itself accept a list that way.
                splitsCommas  = ($kind -eq 'array' -and $scriptText -match ('\$' + [regex]::Escape($name) + '\s*\|\s*ForEach-Object\s*\{\s*\$_\s*-split'))
                help          = $h
                source        = 'ast'
            }
            $params += $entry
        }
        foreach ($k in $ranges.Keys) {
            if (-not ($params | Where-Object { $_.name -eq $k })) { Add-CatalogWarning -File $Rel -Message ('range given for unknown parameter -{0}' -f $k) }
        }
    }

    $lines = [System.IO.File]::ReadAllLines($path)
    return [ordered]@{
        path                  = $Rel
        language              = 'powershell'
        checkId               = $checkId
        scriptName            = $(if ($runName) { $runName } else { [System.IO.Path]::GetFileNameWithoutExtension($Rel) })
        title                 = $runTitle
        riskFromCode          = $runRisk
        versionFromCode       = $codeVersion
        synopsis              = $synopsis
        description           = $description
        notes                 = $notes
        examples              = $examples
        usage                 = $null
        parameters            = $params
        parameterSets         = @($params | ForEach-Object { $_.mandatoryIn + $_.optionalIn } | Select-Object -Unique)
        defaultParameterSet   = $defaultSet
        supportsShouldProcess = $supportsShouldProcess
        requiresVersion       = $(if ($ast.ScriptRequirements -and $ast.ScriptRequirements.RequiredPSVersion) { $ast.ScriptRequirements.RequiredPSVersion.ToString() } else { $null })
        lineCount             = $lines.Count
        generatedRegion       = (Get-GeneratedRegion $lines)
    }
}

# --- Bash ------------------------------------------------------------------------------------
function Read-BashScript {
    param([string]$Rel)
    $path = Join-Path $Root $Rel
    $lines = [System.IO.File]::ReadAllLines($path)
    $init = $lines | Where-Object { $_ -match "^\s*msp_init\s" } | Select-Object -First 1
    if (-not $init) { return $null }
    $q = @([regex]::Matches($init, "'([^']*)'|`"([^`"]*)`"") | ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } })
    # msp_init 'script-name' "$SCRIPT_VERSION" 'ID' 'Risk' 'Title'
    $scriptName = $q[0]; $checkId = $(if ($q.Count -gt 2) { $q[2] }); $runRisk = $(if ($q.Count -gt 3) { $q[3] }); $title = $(if ($q.Count -gt 4) { $q[4] })

    $codeVersion = $null
    $vl = $lines | Where-Object { $_ -match "^SCRIPT_VERSION=['`"]?([0-9][^'`"\s]*)" } | Select-Object -First 1
    if ($vl -and $vl -match "^SCRIPT_VERSION=['`"]?([0-9][^'`"\s]*)") { $codeVersion = $Matches[1] }

    # Header: comment lines from line 2 until the first non-comment line.
    $header = @()
    foreach ($l in $lines | Select-Object -Skip 1) {
        if ($l -notmatch '^#') { break }
        if ($l -match '^# shellcheck') { continue }
        $header += ($l -replace '^# ?', '')
    }

    # Sections by heading (a line with no indent ending in ':' or a known heading).
    $sections = [ordered]@{ '_intro' = @() }
    $cur = '_intro'
    $noteLines = @()
    foreach ($h in $header) {
        if ($h -match '^(Usage|Options|Examples|Checks|Exit codes)\s*:?\s*(.*)$' -and $h -notmatch '^\s') {
            $cur = $Matches[1]; $sections[$cur] = @()
            if ($Matches[2]) { $sections[$cur] += $Matches[2] }
            continue
        }
        if ($h -match '^(Purpose|Use Case|Scope|Risk Level|Prerequisites|Version|Limitations)\s*:') { $cur = '_notes' }
        if ($cur -eq '_notes') { $noteLines += $h; continue }
        if ($h -match '^[A-Z][A-Za-z ()/-]{2,40}:\s*$' -and $h -notmatch '^\s') { $cur = $h.TrimEnd(':').Trim(); $sections[$cur] = @(); continue }
        $sections[$cur] += $h
    }
    $notes = ConvertFrom-NoteBlock $noteLines

    $intro = (($sections['_intro'] -join ' ') -replace '\s+', ' ').Trim()
    $intro = $intro -replace ('^' + [regex]::Escape([System.IO.Path]::GetFileName($Rel)) + '\s*-\s*'), ''
    $usage = $null
    if ($sections.Contains('Usage')) { $usage = (($sections['Usage'] | ForEach-Object { $_.Trim() }) -join ' ') -replace '\s+', ' ' }

    $params = @()
    if ($sections.Contains('Options')) {
        $cur = $null
        foreach ($o in $sections['Options']) {
            if ($o -match '^\s{1,4}(-h, )?(--[a-z][a-z0-9-]*)(?:[ =]([A-Z][A-Za-z0-9_]*(?:\[?,[^\s\]]*\]?)?|[A-Z]+,\.\.\.))?(?:\s+(\S.*))?$') {
                $flag = $Matches[2]; $arg = $Matches[3]; $text = $Matches[4]
                $cur = [ordered]@{ flag = $flag; arg = $arg; help = $(if ($text) { $text.Trim() } else { '' }) }
                $params += $cur
            }
            elseif ($cur -and $o.Trim()) { $cur.help = ('{0} {1}' -f $cur.help, $o.Trim()).Trim() }
        }
    }
    else { Add-CatalogWarning -File $Rel -Message 'no Options: section in the header' }

    $usageFlags = @()
    if ($usage) { $usageFlags = @([regex]::Matches($usage, '--[a-z][a-z0-9-]*') | ForEach-Object { $_.Value } | Select-Object -Unique) }
    $exclusive = @()
    if ($usage) {
        foreach ($m in [regex]::Matches($usage, '\[\s*(--[a-z0-9-]+)[^\[\]|]*\|\s*(--[a-z0-9-]+)[^\[\]]*\]')) { $exclusive += , @($m.Groups[1].Value.TrimStart('-'), $m.Groups[2].Value.TrimStart('-')) }
    }

    $out = @()
    foreach ($p in $params) {
        if ($p.flag -eq '--help') { continue }
        $name = $p.flag.TrimStart('-')
        $kind = 'switch'
        if ($p.arg) {
            $kind = switch -Regex ($p.arg) {
                '^(N|SECONDS|MINUTES|HOURS|DAYS)$' { 'int'; break }
                ',|LIST' { 'array'; break }
                '^(DIR|FILE|PATH)$' { 'path'; break }
                default { 'string' }
            }
        }
        $r = Get-RangeFromText $p.help
        $range = $null; $default = $null
        if ($kind -eq 'int' -and $r.Contains('min')) { $range = [ordered]@{ min = $r.min; max = $r.max } }
        if ($r.Contains('default')) { $default = [ordered]@{ value = $r.default; text = $r.default; static = $true } }
        $ex = @(Get-ExclusionFromText $p.help)
        foreach ($pair in $exclusive) { if ($pair -contains $name) { $ex += @($pair | Where-Object { $_ -ne $name }) } }
        $requires = @(Get-RequirementFromText $p.help)
        if ($usage -and $usageFlags -notcontains $p.flag -and $p.flag -notin @('--rmm', '--active-network')) {
            Add-CatalogWarning -File $Rel -Message ('{0} is in Options but not in the Usage line' -f $p.flag)
        }
        $out += [ordered]@{
            name        = $name
            flag        = $p.flag
            kind        = $kind
            type        = $p.arg
            argName     = $p.arg
            default     = $default
            mandatory   = $false
            mandatoryIn = @()
            optionalIn  = @()
            validateSet = $null
            pattern     = $null
            notEmpty    = $false
            aliases     = @()
            range       = $range
            excludes    = @($ex | Select-Object -Unique)
            requires    = $requires
            help        = $p.help
            source      = 'help-text'
        }
    }
    foreach ($f in $usageFlags) {
        if ($f -ne '--help' -and -not ($params | Where-Object { $_.flag -eq $f })) { Add-CatalogWarning -File $Rel -Message ('{0} is in the Usage line but not described under Options' -f $f) }
    }

    $examples = @()
    if ($sections.Contains('Examples')) { $examples = @($sections['Examples'] | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

    return [ordered]@{
        path                  = $Rel
        language              = 'bash'
        checkId               = $checkId
        scriptName            = $scriptName
        title                 = $title
        riskFromCode          = $runRisk
        versionFromCode       = $codeVersion
        synopsis              = $intro
        description           = $(if ($sections.Contains('Checks')) { ($sections['Checks'] -join "`n").Trim() } else { $null })
        notes                 = $notes
        examples              = $examples
        usage                 = $usage
        parameters            = $out
        parameterSets         = @()
        defaultParameterSet   = $null
        supportsShouldProcess = [bool]($out | Where-Object { $_.flag -eq '--what-if' })
        requiresVersion       = $null
        lineCount             = $lines.Count
        generatedRegion       = (Get-GeneratedRegion $lines)
    }
}

# --- Run -------------------------------------------------------------------------------------
$scripts = @()
foreach ($rel in $candidates) {
    try {
        $rec = if ($rel -like '*.ps1') { Read-PowerShellScript $rel } else { Read-BashScript $rel }
    }
    catch {
        Add-CatalogWarning -File $rel -Message ('could not be read: {0}' -f $_.Exception.Message)
        continue
    }
    if ($null -eq $rec) {
        Add-CatalogWarning -File $rel -Message 'tracked script with no Initialize-MSPRun / msp_init call: not in the catalog'
        continue
    }
    if (-not $rec.checkId) { Add-CatalogWarning -File $rel -Message 'catalog ID could not be read from the run call'; continue }
    $hv = $null
    if ($rec.notes.Contains('Version')) { $hv = ($rec.notes['Version'] -split '\s')[0] }
    if ($hv -and $rec.versionFromCode -and $hv -ne $rec.versionFromCode) { Add-CatalogWarning -File $rel -Message ('header Version {0} differs from the code version {1}' -f $hv, $rec.versionFromCode) }
    $hr = $null
    if ($rec.notes.Contains('Risk Level')) { $hr = ($rec.notes['Risk Level'] -split '\s')[0] }
    if ($hr -and $rec.riskFromCode -and $hr -ne $rec.riskFromCode) { Add-CatalogWarning -File $rel -Message ('header Risk Level {0} differs from the run call {1}' -f $hr, $rec.riskFromCode) }
    foreach ($k in @('Purpose', 'Scope', 'Risk Level', 'Prerequisites', 'Version')) {
        if (-not $rec.notes.Contains($k)) { Add-CatalogWarning -File $rel -Message ('header field "{0}" is missing' -f $k) }
    }
    $scripts += $rec
}

$commit = $null
try { $commit = (& git -C $Root rev-parse HEAD 2>$null) } catch { $commit = $null }

$result = [ordered]@{
    extractor     = 'Export-PortalCatalog.ps1 1.0.0'
    commit        = $commit
    scriptCount   = $scripts.Count
    scripts       = $scripts
    warnings      = $script:Warnings
}
$dir = Split-Path -Parent $OutputPath
if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$json = $result | ConvertTo-Json -Depth 12
[System.IO.File]::WriteAllText($OutputPath, $json, [System.Text.UTF8Encoding]::new($false))
Write-Host ('Catalog: {0} scripts, {1} warnings -> {2}' -f $scripts.Count, $script:Warnings.Count, $OutputPath)
