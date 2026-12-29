# Run from any directory after building PacketScope. Requires PowerShell 5.1+.
[CmdletBinding()]
param([ValidateSet('Debug','Release')][string]$Config = 'Debug')

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "bin\$Config\PacketScope.exe"
$report = Join-Path $PSScriptRoot 'results.csv'
$records = [System.Collections.Generic.List[object]]::new()
$sample = 'samples/README.txt'
$rules = 'PCAP record layout and PacketScope reader checks'

# Compare only the relevant facts, including the exit code. Keep failure details.
function Test-CaptureCase {
    param([string]$Name, [string]$Command, [string]$Expected,
          [string]$Basis, [scriptblock]$Measure, [int]$ExitCode = 0)
    $status = 'FAIL'
    try {
        $params = @()
        if ($Command) { $params = $Command.Split(' ') }
        # Windows PowerShell wraps redirected native stderr as ErrorRecord.
        $ErrorActionPreference = 'Continue'
        $lines = @(& $exe @params 2>&1)
        $code = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        $text = ($lines -join [Environment]::NewLine).Trim()
        if ($code -ne $ExitCode) {
            $actual = "exit=$code | $text"
        } else {
            $actual = [string](& $Measure $text)
            if ($actual -ceq $Expected) { $status = 'PASS' }
            $actual = "exit=$code | $actual"
        }
    } catch { $actual = $_.Exception.Message }
    $records.Add([pscustomobject]@{
        ID = $records.Count + 1
        Test = $Name
        Input = "PacketScope.exe $Command"
        Expected = "exit=$ExitCode | $Expected"
        Actual = $actual
        Basis = $Basis
        Result = $status
    })
    Write-Host "[$status] $Name"
    if ($status -eq 'FAIL') { Write-Host "Expected $Expected; got $actual" }
}

function Get-CaptureSummary([string]$Text) {
    $ids = [regex]::Matches($Text, '(?m)^(\d+)\s+\d+\.') | ForEach-Object { $_.Groups[1].Value }
    $bytes = [regex]::Match($Text, '(?m)^Total Bytes: (\d+)').Groups[1].Value
    return "ids=$($ids -join ',') bytes=$bytes"
}

function Get-CsvText([string]$Path) {
    return (Get-Content -LiteralPath $Path -Encoding UTF8) -join "|"
}

$work = $null
Push-Location $root
try {
    foreach ($file in @($exe,'samples/basic.pcap','samples/short_frame.pcap','samples/empty.pcap',
                        'samples/unsupported_linktype.pcap','samples/expected_packets.csv','samples/expected_ip_stats.csv')) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing file: $file" }
    }
    # Use a unique relative path so no existing capture or export is overwritten.
    $folder = 'tests/run-' + [guid]::NewGuid().ToString('N')
    $work = New-Item -ItemType Directory -Path $folder
    $summary = { param($text) Get-CaptureSummary $text }
    $message = { param($text) $text }
    Test-CaptureCase 'Default capture' '' 'ids=1,2,3,4,5,6 bytes=374' $sample $summary
    Test-CaptureCase 'IP either endpoint' '--ip 10.0.0.2' 'ids=1,2,3,4,5 bytes=300' $sample $summary
    Test-CaptureCase 'IP and TCP' '--ip 10.0.0.2 --protocol TCP' 'ids=1,2,3 bytes=180' $sample $summary
    Test-CaptureCase 'Three filters' '--ip 10.0.0.2 --protocol TCP --port 443' 'ids=1,2,3 bytes=180' $sample $summary
    Test-CaptureCase 'UDP' '--protocol UDP' 'ids=4,5 bytes=120' $sample $summary
    Test-CaptureCase 'Port' '--port 51000' 'ids=6 bytes=74' $sample $summary
    Test-CaptureCase 'No matches' '--ip 10.0.0.99' 'ids= bytes=0' $sample $summary

    Test-CaptureCase 'Clear and inspect' '--protocol UDP --clear --packet 6' 'ids=1,2,3,4,5,6 bytes=374; TCP 51000 -> 443' 'samples/expected_packets.csv row 6' {
        param($text)
        $detail = [regex]::Match($text,'(?s)===== Packet 6 =====.*?Protocol: (\w+)\s+Source Port: (\d+)\s+Destination Port: (\d+)')
        "$(Get-CaptureSummary $text); $($detail.Groups[1].Value) $($detail.Groups[2].Value) -> $($detail.Groups[3].Value)"
    }

    Test-CaptureCase 'Full CSV export' "--export $folder/full" 'packets.csv and ip_stats.csv match; protocol_stats.csv matches' 'samples/expected_*.csv and samples/README.txt' {
        foreach ($table in 'packets','ip_stats') {
            if ((Get-CsvText "$folder/full/$table.csv") -cne (Get-CsvText "samples/expected_$table.csv")) {
                throw "Unexpected rows in $table.csv"
            }
        }
        if ((Get-CsvText "$folder/full/protocol_stats.csv") -cne 'protocol,packets,bytes|TCP,4,254|UDP,2,120|Total,6,374') {
            throw 'Unexpected protocol summary'
        }
        'packets.csv and ip_stats.csv match; protocol_stats.csv matches'
    }
    Test-CaptureCase 'Filtered CSV and tie order' "--protocol UDP --export $folder/udp" '4,5; 10.0.0.1,10.0.0.2; TCP,0,0|UDP,2,120|Total,2,120' 'UDP packets 4 and 5; equal totals ordered by numeric IP' {
        $ids = (Import-Csv "$folder/udp/packets.csv").packet -join ','
        $ips = (Import-Csv "$folder/udp/ip_stats.csv").ip -join ','
        $totals = (Get-Content "$folder/udp/protocol_stats.csv" | Select-Object -Skip 1) -join '|'
        "$ids; $ips; $totals"
    }

    Test-CaptureCase 'Empty capture' 'samples/empty.pcap' 'True; ids= bytes=0' $sample {
        param($text) "$($text.Contains('No packets in this capture.')); $(Get-CaptureSummary $text)"
    }
    Test-CaptureCase 'Short frame' 'samples/short_frame.pcap' 'True; ids=1 bytes=0' $sample {
        param($text) "$($text.Contains('Incomplete Ethernet header')); $(Get-CaptureSummary $text)"
    }
    Test-CaptureCase 'RAW IP' 'samples/unsupported_linktype.pcap' 'Unsupported link type. Ethernet required.' $sample $message 1
    Test-CaptureCase 'Missing file' "$folder/missing.pcap" "Failed to open file: $folder/missing.pcap" 'Nonexistent input path' $message 1
    Test-CaptureCase 'Packet out of range' '--packet 7' 'True' 'basic.pcap has six records; expect out of range' {
        param($text) $text.Contains('Packet number out of range.')
    } 2
    foreach ($key in '--port 65536','--ip 256.0.0.1','--protocol ICMP','--port 1 --port 2') {
        Test-CaptureCase "Reject $key" $key 'Invalid, missing or duplicate option' 'CLI: uint16 port, IPv4 octets, TCP/UDP, no duplicates' {
            param($text) ($text -split ':')[0]
        } 2
    }

    # Reuse frame 1. Only the PCAP headers change byte order, never Ethernet data.
    $basic = [IO.File]::ReadAllBytes((Join-Path $root 'samples/basic.pcap'))
    $fixture = Join-Path $work.FullName 'input.pcap'
    $inputFile = "$folder/input.pcap"
    foreach ($precision in 6,9) {
        foreach ($order in 'little','big') {
            [byte[]]$frame = $basic[0..99]
            if ($precision -eq 9) { $frame[0] = 0x4d; $frame[1] = 0x3c }
            $limit = [int][math]::Pow(10,$precision)
            foreach ($fraction in ($limit-1),$limit) {
                [byte[]]$data = $frame.Clone()
                [BitConverter]::GetBytes([int]$fraction).CopyTo($data,28)
                if ($order -eq 'big') {
                    foreach ($offset in 4,6) { [array]::Reverse($data,$offset,2) }
                    foreach ($offset in 0,8,12,16,20,24,28,32,36) { [array]::Reverse($data,$offset,4) }
                }
                [IO.File]::WriteAllBytes($fixture,$data)
                $name = "$order endian, precision $precision, fraction $fraction"
                if ($fraction -eq $limit) {
                    Test-CaptureCase $name $inputFile 'Invalid timestamp in packet 1' $rules {
                        param($text) ($text -split ':')[0]
                    } 1
                } else {
                    Test-CaptureCase $name $inputFile "$order-endian 1700000000.$fraction; ids=1 bytes=60" $rules {
                        param($text)
                        $endian = [regex]::Match($text,'File byte order: (\S+)').Groups[1].Value
                        $time = [regex]::Match($text,'(?m)^1\s+(\d+\.\d+)').Groups[1].Value
                        "$endian $time; $(Get-CaptureSummary $text)"
                    }
                }
            }
        }
    }
    [IO.File]::WriteAllBytes($fixture,[byte[]]::new(24))
    Test-CaptureCase 'Zero magic' $inputFile 'Invalid classic PCAP magic number.' $rules $message 1
    [IO.File]::WriteAllBytes($fixture,[byte[]]$basic[0..19])
    Test-CaptureCase '20-byte global header' $inputFile 'Incomplete PCAP global header.' $rules $message 1
    [IO.File]::WriteAllBytes($fixture,[byte[]]$basic[0..109])
    Test-CaptureCase '10-byte second record header' $inputFile 'Incomplete header of packet 2.' $rules $message 1
    [IO.File]::WriteAllBytes($fixture,[byte[]]$basic[0..129])
    Test-CaptureCase '14 of 60 frame bytes' $inputFile 'Incomplete data of packet 2: expected 60 bytes, got 14.' $rules $message 1

    # With all frame padding removed, the 54 captured bytes still hold both headers.
    [byte[]]$partial = $basic[0..93]
    $partial[32] = 54
    [IO.File]::WriteAllBytes($fixture,$partial)
    Test-CaptureCase 'caplen 54, original length 60' $inputFile 'Truncated; ids=1 bytes=60' 'Frame 1: 14 Ethernet + 20 IPv4 + 20 TCP; count original length' {
        param($text) "$([regex]::Match($text,'Truncated').Value); $(Get-CaptureSummary $text)"
    }
    $partial[32] = 61
    [IO.File]::WriteAllBytes($fixture,$partial)
    Test-CaptureCase 'caplen 61 greater than len 60' $inputFile 'Invalid captured length in packet 1' $rules {
        param($text) ($text -split ':')[0]
    } 1

    # Alter one field at a time. A rejected 60-byte frame leaves five valid frames.
    foreach ($case in @(
        @{Name='IPv4 IHL below 5'; Offset=54; Value=0x44; Status='Invalid or incomplete IPv4 datagram'}
        @{Name='IPv4 more fragments'; Offset=60; Value=0x20; Status='IPv4 fragment skipped'}
        @{Name='TCP data offset below 5'; Offset=86; Value=0x40; Status='Invalid or incomplete TCP header'}
        @{Name='UDP length below 8'; Offset=307; Value=7; Status='Invalid or incomplete UDP datagram'}
    )) {
        $data = $basic.Clone()
        $data[$case.Offset] = $case.Value
        [IO.File]::WriteAllBytes($fixture,$data)
        Test-CaptureCase $case.Name $inputFile "$($case.Status); parsed=5 bytes=314" 'Only valid unfragmented packets count; 374 - 60 = 314' {
            param($text)
            $reason = [regex]::Match($text,'(?m)^\d+\s+\d+\.\d+.*?\s+60[ \t]+((?:Invalid|IPv4)[^\r\n]+)').Groups[1].Value
            $count = [regex]::Match($text,'Parsed Packets: (\d+)').Groups[1].Value
            $length = [regex]::Match($text,'Total Bytes: (\d+)').Groups[1].Value
            "$reason; parsed=$count bytes=$length"
        }
    }

    $records | Export-Csv -LiteralPath $report -NoTypeInformation -Encoding UTF8
    $failed = @($records | Where-Object Result -eq 'FAIL').Count
    Write-Host "Passed: $($records.Count - $failed)  Failed: $failed  Report: $report"
} finally {
    if ($work -and $work.Parent.FullName -eq $PSScriptRoot -and $work.Name -match '^run-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $work.FullName -Recurse -Force
    }
    Pop-Location
}
if ($failed) { exit 1 }
exit 0
