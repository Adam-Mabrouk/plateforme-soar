<#
.SYNOPSIS
  Crée les trois VM du laboratoire SOAR dans VMware Workstation.
.EXAMPLE
  .\creer-vm.ps1                       # télécharge Ubuntu et crée les trois VM
  .\creer-vm.ps1 -Action Wazuh         # installe Wazuh dans la VM serveur et le vérifie
  .\creer-vm.ps1 -Action Incidents     # installe TheHive et Cortex et les vérifie
  .\creer-vm.ps1 -Action N8n           # installe n8n et ses workflows
  .\creer-vm.ps1 -Action Scenario1 -Variante echec    # ou succes ; joue l'attaque et garde les traces
  .\creer-vm.ps1 -Action Scenario2 -Variante malveillant   # ou benin ; attend ta décision
  .\creer-vm.ps1 -Action Tracecat      # installe Tracecat et le workflow 3 ; Ollama doit tourner sur le PC
  .\creer-vm.ps1 -Action Scenario3 -Variante attaque   # ou legitime ; l'IA donne un avis, tu décides
  .\creer-vm.ps1 -Action Scenario4     # piège l'IA : un faux message glissé dans les journaux, puis sa détection
  .\creer-vm.ps1 -Action MotsDePasse   # remplace ceux de TheHive et de n8n
  .\creer-vm.ps1 -Action Cles          # demande les clés OTX, VirusTotal et AbuseIPDB
  .\creer-vm.ps1 -Action Memoire -RamServeurMo 12288   # change la RAM de la VM serveur
  .\creer-vm.ps1 -Action Isoler        # retire l'accès Internet de la victime et de l'attaquant
  .\creer-vm.ps1 -Action Connecter     # le rend, le temps d'installer un paquet
  .\creer-vm.ps1 -Action Demarrer      # ou Arreter
#>
param(
  [ValidateSet('Creer','Isoler','Connecter','Demarrer','Arreter','Wazuh','Incidents','N8n','Cles','Memoire','MotsDePasse','Tracecat','Scenario1','Scenario2','Scenario3','Scenario4')][string]$Action = 'Creer',
  [ValidateSet('echec','succes','malveillant','benin','attaque','legitime','piege')][string]$Variante,   # Scenario1 : echec ou succes ; Scenario2 : malveillant ou benin ; Scenario3 : attaque ou legitime ; Scenario4 : piege (seule variante)
  [string]$Dossier = 'C:\VM-SOAR',
  [string]$VMware = "${env:ProgramFiles(x86)}\VMware\VMware Workstation",
  [int]$RamServeurMo = 8192,
  [string]$PrefixeLabo,      # détecté sur VMnet1, par exemple 192.168.56
  [string]$PrefixeGestion    # détecté sur VMnet8
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Les VM écrivent en UTF-8.
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$Version = '20261213'
$ImageUrl = "https://cloud-images.ubuntu.com/releases/noble/release-$Version/ubuntu-24.04-server-cloudimg-amd64.vmdk"
$ImageSha = 'b96aab91c1eb75bb7f3bb74879190a2e22d19bac10623049c86ada6788927cd5'
$Modele = 'qwen3:4b-instruct'
$vmrun = Join-Path $VMware 'vmrun.exe'
$vdisk = Join-Path $VMware 'vmware-vdiskmanager.exe'
$cle = Join-Path $Dossier 'cle\soar_labo'
$connus = Join-Path $Dossier 'cle\known_hosts'

function Prefixe([string]$reseau) {
  $a = Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias "VMware Network Adapter $reseau" -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $a) { throw "Adaptateur $reseau introuvable. Ouvre le Virtual Network Editor de VMware et active-le." }
  if ($a.PrefixLength -ne 24) { throw "$reseau n'est pas en /24, indique les préfixes à la main." }
  return ($a.IPAddress -replace '\.\d+$', '')
}
if (-not $PrefixeLabo) { $PrefixeLabo = Prefixe 'VMnet1' }
if (-not $PrefixeGestion) { $PrefixeGestion = Prefixe 'VMnet8' }

$VMs = @(
  @{ Nom='serveur';   Ip="$PrefixeLabo.10"; Num=1; Cpu=4; Ram=$RamServeurMo; Disque='80GB'; Paquets='docker.io, docker-compose-v2, openssl, curl' },
  @{ Nom='victime';   Ip="$PrefixeLabo.20"; Num=2; Cpu=1; Ram=1536; Disque='15GB'; Paquets='rsyslog, cron, auditd, iptables, curl, gpg' },
  @{ Nom='attaquant'; Ip="$PrefixeLabo.30"; Num=3; Cpu=1; Ram=1024; Disque='12GB'; Paquets='hydra, sshpass, nmap, curl, python3' }
)
function Vmx($vm) { Join-Path $Dossier "soar-$($vm.Nom)\soar-$($vm.Nom).vmx" }

function Lancer([string]$exe, [string[]]$arguments) {
  & $exe @arguments
  if ($LASTEXITCODE -ne 0) { throw "Échec : $exe $($arguments -join ' ')" }
}
function EnMarche($vm) { return [bool]((& $vmrun -T ws list) -contains (Vmx $vm)) }
function Demarrer($vm) { if (-not (EnMarche $vm)) { Lancer $vmrun @('-T','ws','start',(Vmx $vm),'nogui') } }
function Arreter($vm) { if (EnMarche $vm) { Lancer $vmrun @('-T','ws','stop',(Vmx $vm),'soft') } }

function Distant($vm, [string]$commande) {
  # Les messages de ssh sur stderr ne doivent pas arrêter le script.
  $avant = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try {
    $s = & ssh -i $cle -o "UserKnownHostsFile=`"$connus`"" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 -o BatchMode=yes "soar@$($vm.Ip)" $commande 2>$null
    return @{ Code = $LASTEXITCODE; Sortie = ($s -join "`n") }
  } finally { $ErrorActionPreference = $avant }
}
function Attendre($vm, [int]$minutes) {
  $fin = (Get-Date).AddMinutes($minutes)
  while ((Get-Date) -lt $fin) {
    $r = Distant $vm 'if [ -e /opt/soar/echec ]; then echo echec; elif [ -e /opt/soar/pret ]; then echo pret; fi'
    if ($r.Sortie -eq 'pret') { Write-Host "OK    $($vm.Nom) est prête ($($vm.Ip))"; return }
    if ($r.Sortie -eq 'echec') {
      Write-Host (Distant $vm 'sudo tail -20 /var/log/soar-preparer.log').Sortie
      throw "La préparation de $($vm.Nom) a échoué."
    }
    Start-Sleep -Seconds 10
  }
  throw "$($vm.Nom) ne répond pas après $minutes minutes. Voir $Dossier\soar-$($vm.Nom)\console.log"
}
function Regler($vm, [string]$option, [string]$valeur) {
  # Le fichier .vmx ne se modifie que VM éteinte.
  Arreter $vm
  $f = Vmx $vm
  $lignes = [IO.File]::ReadAllLines($f) -replace "^$([regex]::Escape($option)) = .*", "$option = `"$valeur`""
  [IO.File]::WriteAllLines($f, [string[]]$lignes)
  Demarrer $vm
  Attendre $vm 5
}
function Internet($vm, [bool]$actif) {
  # ethernet1 est la carte NAT.
  $valeur = if ($actif) { 'TRUE' } else { 'FALSE' }
  Regler $vm 'ethernet1.present' $valeur
}
function MettreALHeure {
  # Sans Internet, la victime et l'attaquant dérivent. On les règle sur la VM serveur.
  foreach ($vm in $VMs[2], $VMs[1]) {
    $ecart = [long](Distant $vm 'date +%s').Sortie - [long](Distant $VMs[0] 'date +%s').Sortie
    if ([Math]::Abs($ecart) -le 3) { continue }
    $r = Distant $vm "sudo date -u -s @$((Distant $VMs[0] 'date +%s').Sortie)"
    if ($r.Code -ne 0) { throw "Horloge de $($vm.Nom) non réglée." }
    Write-Host "Horloge de $($vm.Nom) corrigée de $(-$ecart) s"
    if ($vm.Nom -eq 'victime') {
      # L'agent mesure ses délais avec l'horloge : il doit repartir après un saut.
      $r = Distant $vm 'sudo systemctl restart wazuh-agent'
      Start-Sleep -Seconds 30
    }
  }
}
function OptionsSsh { @('-i', $cle, '-o', "UserKnownHostsFile=`"$connus`"", '-o', 'StrictHostKeyChecking=accept-new') }
function Deployer([string]$commande) {
  # Copie le projet dans la VM serveur, puis y lance la commande. Le .env de la VM n'est jamais remplacé.
  $s = $VMs[0]
  Lancer 'ssh' ((OptionsSsh) + @("soar@$($s.Ip)", 'mkdir -p soar'))
  Push-Location (Split-Path $PSScriptRoot)
  try { Lancer 'scp' ((OptionsSsh) + @('-q', '-r', 'deploy', 'scripts', 'workflows', '.env.example', "soar@$($s.Ip):soar/")) } finally { Pop-Location }
  Lancer 'ssh' ((OptionsSsh) + @("soar@$($s.Ip)", "cd soar && $commande"))
}
function ProtegerCle {
  # ssh refuse une clé que d'autres comptes Windows peuvent lire. S-1-5-18 : SYSTEM, S-1-5-32-544 : Administrateurs.
  if (Test-Path $cle) { & icacls.exe $cle /inheritance:r /grant:r "$([Security.Principal.WindowsIdentity]::GetCurrent().Name):F" '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null }
}
function Copier($vm, [string]$source) {
  Push-Location (Split-Path $PSScriptRoot)
  try { Lancer 'scp' ((OptionsSsh) + @('-q', '-r', $source, "soar@$($vm.Ip):")) } finally { Pop-Location }
}
function DossierTraces([string]$nom) {
  $local = Join-Path (Split-Path $PSScriptRoot) "validation\$nom"
  New-Item -ItemType Directory -Force $local | Out-Null
  return $local
}
# Commande qui lit les réponses de Wazuh sur la victime depuis le début du scénario, sans celles des essais précédents.
function LireReponses([string]$motif, [int]$debut) {
  "sudo grep $motif /var/ossec/logs/active-responses.log | awk -v j=`$(date -d @$debut +%Y/%m/%d) -v h=`$(date -d @$debut +%H:%M:%S) '`$1 > j || (`$1 == j && `$2 >= h)'"
}

function RapporterTraces([string]$nom, [int]$debut, [string]$option = '') {
  $s = $VMs[0]
  Lancer 'ssh' ((OptionsSsh) + @("soar@$($s.Ip)", "cd soar && python3 scripts/exporter-traces.py traces/$nom $debut $option".Trim()))
  Lancer 'scp' ((OptionsSsh) + @('-q', '-r', "soar@$($s.Ip):soar/traces/$nom", (Join-Path (Split-Path $PSScriptRoot) 'validation')))
}
function OuvrirIa {
  # Le modèle répond sur ce PC. Un tunnel SSH le rend joignable par les conteneurs de la VM, et par eux seuls.
  # Rien n'est ouvert dans le pare-feu de Windows. L'appelant arrête le tunnel à la fin.
  try { $modeles = (Invoke-RestMethod 'http://127.0.0.1:11434/api/tags' -TimeoutSec 10).models.name } catch { throw 'Ollama ne répond pas : ouvre l''application Ollama, puis relance.' }
  if ($modeles -notcontains $Modele) { throw "Modèle absent : lance « ollama pull $Modele », puis relance." }
  Write-Host 'Chargement du modèle...'
  Invoke-RestMethod 'http://127.0.0.1:11434/api/generate' -Method Post -ContentType 'application/json' -Body (@{ model=$Modele; keep_alive='40m' } | ConvertTo-Json) -TimeoutSec 300 | Out-Null
  # 172.17.0.1 : adresse de la VM sur le réseau de Docker.
  $options = (OptionsSsh) + @('-N', '-o', 'BatchMode=yes', '-o', 'ExitOnForwardFailure=yes', '-o', 'ServerAliveInterval=15', '-R', '172.17.0.1:11434:127.0.0.1:11434', "soar@$($VMs[0].Ip)")
  $tunnel = Start-Process ssh -ArgumentList $options -PassThru -WindowStyle Hidden
  foreach ($i in 1..10) {
    Start-Sleep -Seconds 1
    if ((Distant $VMs[0] 'bash soar/scripts/verifier-ia.sh 2>/dev/null').Code -eq 0) { Write-Host 'OK    IA locale joignable depuis Tracecat'; return $tunnel }
  }
  Stop-Process -InputObject $tunnel -ErrorAction SilentlyContinue
  throw 'Le tunnel vers Ollama ne s''ouvre pas.'
}
function B64([string]$texte) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($texte)) }
function Lire([string]$nom) {
  # Lecture en UTF-8 et fins de ligne Linux, quelle que soit la configuration de Git.
  [IO.File]::ReadAllText((Join-Path $PSScriptRoot "cloud-init\$nom"), [Text.Encoding]::UTF8).Replace("`r`n", "`n")
}

function Creer($vm, [string]$base) {
  $rep = Join-Path $Dossier "soar-$($vm.Nom)"
  if (Test-Path (Vmx $vm)) { Write-Host "      $($vm.Nom) existe déjà, conservée"; return }
  New-Item -ItemType Directory -Force $rep | Out-Null
  $disque = Join-Path $rep 'disque.vmdk'
  if (Test-Path $disque) { throw "Une création précédente a été interrompue. Vérifie puis supprime $rep." }
  Lancer $vdisk @('-r', $base, '-t', '0', $disque)
  Lancer $vdisk @('-x', $vm.Disque, $disque)

  $ips = @{ '__IP_SERVEUR__'=$VMs[0].Ip; '__IP_VICTIME__'=$VMs[1].Ip; '__IP_ATTAQUANT__'=$VMs[2].Ip }
  $prep = Lire "$($vm.Nom).sh"
  $user = Lire 'commun.yaml'
  foreach ($k in $ips.Keys) { $prep = $prep.Replace($k, $ips[$k]); $user = $user.Replace($k, $ips[$k]) }
  $user = $user.Replace('__CLE_PUBLIQUE__', (Get-Content "$cle.pub" -Raw).Trim())
  $user = $user.Replace('__PAQUETS__', $vm.Paquets).Replace('__PREPARER_B64__', (B64 $prep))

  $macLabo = '00:50:56:20:00:{0:x2}' -f $vm.Num
  $macNat = '00:50:56:20:01:{0:x2}' -f $vm.Num
  if ($vm.Nom -eq 'serveur') {
    $nat = "dhcp4: false, addresses: [$PrefixeGestion.10/24], routes: [{to: default, via: $PrefixeGestion.2}], nameservers: {addresses: [$PrefixeGestion.2]}"
  } else { $nat = 'dhcp4: true' }
  $meta = @"
instance-id: soar-$($vm.Nom)-1
local-hostname: $($vm.Nom)
network:
  version: 2
  ethernets:
    labo: {match: {macaddress: "$macLabo"}, set-name: labo, addresses: [$($vm.Ip)/24], optional: true}
    nat: {match: {macaddress: "$macNat"}, set-name: nat, $nat, optional: true}
"@.Replace("`r`n", "`n")

  $vmx = @"
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "19"
displayName = "SOAR - $($vm.Nom)"
guestOS = "ubuntu-64"
firmware = "bios"
numvcpus = "$($vm.Cpu)"
cpuid.coresPerSocket = "$($vm.Cpu)"
memsize = "$($vm.Ram)"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
vmci0.present = "TRUE"
scsi0.present = "TRUE"
scsi0.virtualDev = "pvscsi"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "disque.vmdk"
ethernet0.present = "TRUE"
ethernet0.virtualDev = "vmxnet3"
ethernet0.connectionType = "hostonly"
ethernet0.addressType = "static"
ethernet0.address = "$macLabo"
ethernet1.present = "TRUE"
ethernet1.virtualDev = "vmxnet3"
ethernet1.connectionType = "nat"
ethernet1.addressType = "static"
ethernet1.address = "$macNat"
serial0.present = "TRUE"
serial0.fileType = "file"
serial0.fileName = "console.log"
svga.vramSize = "16777216"
sound.present = "FALSE"
usb.present = "FALSE"
floppy0.present = "FALSE"
tools.syncTime = "TRUE"
guestinfo.metadata = "$(B64 $meta)"
guestinfo.metadata.encoding = "base64"
guestinfo.userdata = "$(B64 $user)"
guestinfo.userdata.encoding = "base64"
"@
  [IO.File]::WriteAllText((Vmx $vm), $vmx.Replace("`r`n", "`n").Replace("`n", "`r`n"), (New-Object Text.UTF8Encoding $false))
  Demarrer $vm
}

foreach ($o in $vmrun, $vdisk) { if (-not (Test-Path $o)) { throw "Introuvable : $o. Précise -VMware." } }

ProtegerCle
switch ($Action) {
  'Demarrer'  { $VMs | ForEach-Object { Demarrer $_ } }
  'Arreter'   { $VMs[2], $VMs[1], $VMs[0] | ForEach-Object { Arreter $_ } }
  'Isoler'    { $VMs[1], $VMs[2] | ForEach-Object { Internet $_ $false } }
  'Connecter' { $VMs[1], $VMs[2] | ForEach-Object { Internet $_ $true } }
  'Memoire' { Regler $VMs[0] 'memsize' "$RamServeurMo" }
  'Wazuh' {
    Deployer 'bash scripts/init-wazuh.sh && docker compose --env-file .env -f deploy/wazuh/docker-compose.yml up -d --quiet-pull && bash scripts/verifier-wazuh.sh'
    Write-Host "Tableau de bord : https://$PrefixeGestion.10:8443 (compte admin, mot de passe INDEXER_PASSWORD dans ~/soar/.env de la VM serveur)"
  }
  'Incidents' {
    Deployer 'bash scripts/init-incidents.sh && docker compose --env-file .env -f deploy/incidents/docker-compose.yml up -d --quiet-pull --wait && python3 scripts/configurer-incidents.py && python3 scripts/verifier-incidents.py'
    Write-Host "TheHive : http://$PrefixeGestion.10:9000/thehive (compte analyste@soar.labo, mot de passe THEHIVE_ANALYSTE_PASSWORD dans ~/soar/.env)"
    Write-Host "Cortex  : http://$PrefixeGestion.10:9001/cortex (compte admin, mot de passe CORTEX_ADMIN_PASSWORD)"
  }
  'N8n' {
    # Script de quarantaine du workflow 2, sur la victime. Seul root peut le modifier.
    Copier $VMs[1] 'deploy/victime/soar-quarantaine'
    $r = Distant $VMs[1] "sed -i 's/\r`$//' soar-quarantaine && sudo install -o root -g wazuh -m 750 soar-quarantaine /var/ossec/active-response/bin/ && rm soar-quarantaine"
    if ($r.Code -ne 0) { throw 'Le script de quarantaine n''a pas pu être installé sur la victime.' }
    Write-Host 'OK    victime : script de quarantaine installé'
    # Le manager est recréé pour relire ossec.conf et le script d'envoi des alertes.
    Deployer 'bash scripts/init-wazuh.sh && bash scripts/init-n8n.sh && docker compose --env-file .env -f deploy/wazuh/docker-compose.yml up -d --quiet-pull --force-recreate --wait wazuh.manager && docker compose --env-file .env -f deploy/n8n/docker-compose.yml up -d --quiet-pull --wait && python3 scripts/configurer-n8n.py'
    Write-Host "n8n : http://$PrefixeGestion.10:5678 (compte analyste@soar.labo, mot de passe N8N_OWNER_PASSWORD dans ~/soar/.env)"
  }
  'Scenario1' {
    if (-not $Variante) { $Variante = 'succes' }
    if ($Variante -notin 'echec','succes') { throw 'Scenario1 : -Variante echec ou succes.' }
    $s = $VMs[0]; $a = $VMs[2]
    # Pour une victime créée avant ce réglage : une ligne de journal par échec SSH.
    $r = Distant $VMs[1] "sudo sed -i 's/^\`$RepeatedMsgReduction on/`$RepeatedMsgReduction off/' /etc/rsyslog.conf && sudo systemctl restart rsyslog"
    if ($r.Code -ne 0) { throw 'La victime ne répond pas.' }
    # Reculer l'horloge pendant un blocage retarderait sa levée, et l'attaque ne passerait pas.
    if ((Distant $VMs[1] "sudo iptables -S INPUT | grep -c -- '-s $($a.Ip)/32 -j DROP'").Sortie -ne '0') {
      throw "L'attaquant est encore bloqué. Attends la fin des 10 minutes, puis relance."
    }
    MettreALHeure
    $debut = [int](Distant $s 'date +%s').Sortie
    $nom = "s1-$Variante-" + (Get-Date -Format 'yyyyMMdd-HHmm')
    $local = DossierTraces $nom
    Copier $a 'scenarios'
    $r = Distant $a "bash scenarios/s1-force-brute.sh $Variante"
    Write-Host $r.Sortie
    [IO.File]::WriteAllText((Join-Path $local 'attaquant.txt'), $r.Sortie + "`n")
    if ($r.Code -ne 0) { Write-Host 'ATTENTION : le blocage n''a pas été constaté par l''attaquant.' }
    Start-Sleep -Seconds 10
    $pf = Distant $VMs[1] ('sudo iptables -S INPUT; ' + (LireReponses 'firewall-drop' $debut))
    [IO.File]::WriteAllText((Join-Path $local 'victime-reponse.txt'), $pf.Sortie + "`n")
    RapporterTraces $nom $debut
    Write-Host "Traces : $local"
    Write-Host 'Le blocage dure 10 minutes : attends avant de rejouer ce scénario.'
  }
  'Scenario2' {
    if (-not $Variante) { $Variante = 'malveillant' }
    if ($Variante -notin 'malveillant','benin') { throw 'Scenario2 : -Variante malveillant ou benin.' }
    $s = $VMs[0]; $v = $VMs[1]; $a = $VMs[2]
    MettreALHeure
    $debut = [int](Distant $s 'date +%s').Sortie
    $nom = "s2-$Variante-" + (Get-Date -Format 'yyyyMMdd-HHmm')
    $local = DossierTraces $nom
    Copier $a 'scenarios'
    Copier $v 'scenarios'
    # L'attaquant sert le fichier pendant 3 minutes, en arrière-plan.
    $r = Distant $a 'nohup bash scenarios/s2-serveur.sh >/dev/null 2>&1 </dev/null & sleep 2; curl -fs -o /dev/null http://localhost:8000/notes.txt'
    if ($r.Code -ne 0) { throw 'L''attaquant ne sert pas le fichier.' }
    $r = Distant $v "sudo bash scenarios/s2-depot.sh $Variante http://$($a.Ip):8000"
    Write-Host $r.Sortie
    if ($r.Code -ne 0) { throw 'Le dépôt du fichier a échoué.' }
    [IO.File]::WriteAllText((Join-Path $local 'victime-attaque.txt'), $r.Sortie + "`n")
    Write-Host "TheHive : http://$PrefixeGestion.10:9000/thehive"
    RapporterTraces $nom $debut '--attendre-decision'
    $pf = Distant $v ('sudo ls -la /srv/depot /etc/cron.d /var/ossec/quarantaine; ' + (LireReponses 'soar-quarantaine' $debut))
    [IO.File]::WriteAllText((Join-Path $local 'victime-reponse.txt'), $pf.Sortie + "`n")
    Write-Host "Traces : $local"
  }
  'Tracecat' {
    $s = $VMs[0]; $v = $VMs[1]
    $r = Distant $s "awk '/MemTotal/ {print int(`$2/1024)}' /proc/meminfo"
    if ([int]$r.Sortie -lt 10000) { throw 'La VM serveur a moins de 10 Go de RAM : lance -Action Memoire -RamServeurMo 12288, puis relance.' }
    # Règles auditd de la victime.
    Copier $v 'deploy/victime/soar-audit.rules'
    $r = Distant $v "sed -i 's/\r`$//' soar-audit.rules && sudo install -o root -g root -m 640 soar-audit.rules /etc/audit/rules.d/soar.rules && rm soar-audit.rules && sudo augenrules --load >/dev/null; sudo auditctl -l | grep -c 'soar-'"
    if ($r.Sortie -ne '2') { throw 'Les règles auditd ne sont pas chargées sur la victime.' }
    Write-Host 'OK    victime : règles auditd chargées'
    # Le tunnel d'OuvrirIa a besoin de ce réglage de sshd.
    $r = Distant $s "echo 'GatewayPorts clientspecified' | sudo tee /etc/ssh/sshd_config.d/10-soar.conf >/dev/null && sudo sshd -t && sudo systemctl reload ssh"
    if ($r.Code -ne 0) { throw 'Le réglage de sshd a échoué.' }
    Deployer 'bash scripts/init-wazuh.sh && bash scripts/init-tracecat.sh && docker compose --env-file .env -f deploy/wazuh/docker-compose.yml up -d --quiet-pull --force-recreate --wait wazuh.manager && docker compose --env-file .env -f deploy/tracecat/docker-compose.yml up -d --quiet-pull --wait && python3 scripts/configurer-tracecat.py'
    $tunnel = OuvrirIa
    Stop-Process -InputObject $tunnel
    Write-Host "Tracecat : http://$PrefixeGestion.10:8080 (compte analyste@soar.labo, mot de passe TRACECAT_ADMIN_PASSWORD dans ~/soar/.env)"
  }
  'Scenario3' {
    if (-not $Variante) { $Variante = 'attaque' }
    if ($Variante -notin 'attaque','legitime') { throw 'Scenario3 : -Variante attaque ou legitime.' }
    $s = $VMs[0]; $v = $VMs[1]; $a = $VMs[2]
    MettreALHeure
    $tunnel = OuvrirIa
    try {
      $debut = [int](Distant $s 'date +%s').Sortie
      $nom = "s3-$Variante-" + (Get-Date -Format 'yyyyMMdd-HHmm')
      $local = DossierTraces $nom
      Copier $a 'scenarios'
      Copier $v 'scenarios'
      # L'attaquant attend l'envoi pendant 3 minutes, en arrière-plan.
      $r = Distant $a 'nohup bash scenarios/s3-serveur.sh >/dev/null 2>&1 </dev/null & sleep 2; curl -fs -o /dev/null http://localhost:8000/'
      if ($r.Code -ne 0) { throw 'L''attaquant n''écoute pas.' }
      $r = Distant $v "echo '$Variante http://$($a.Ip):8000' | sudo bash scenarios/s3-compte.sh"
      Write-Host $r.Sortie
      if ($r.Code -ne 0) { throw 'Le scénario a échoué sur la victime.' }
      [IO.File]::WriteAllText((Join-Path $local 'victime-attaque.txt'), $r.Sortie + "`n")
      Write-Host "TheHive : http://$PrefixeGestion.10:9000/thehive. Le dossier s'ouvre dans environ une minute."
      RapporterTraces $nom $debut '--attendre-decision'
      $compte = if ($Variante -eq 'attaque') { 'support2' } else { 'stagiaire2' }
      $pf = Distant $v ("sudo passwd -S $compte; " + (LireReponses 'disable-account' $debut))
      Write-Host "État du compte (P : utilisable, L : verrouillé) : $(($pf.Sortie -split "`n")[0])"
      [IO.File]::WriteAllText((Join-Path $local 'victime-reponse.txt'), $pf.Sortie + "`n")
      Write-Host "Traces : $local"
    } finally { Stop-Process -InputObject $tunnel -ErrorAction SilentlyContinue }
  }
  'Scenario4' {
    # Même workflow que le scénario 3, mais l'attaquant glisse en plus un faux message dans les
    # journaux pour tromper l'IA (injection indirecte, MITRE ATLAS AML.T0051.001). La règle Wazuh
    # 100320 signale la tentative, et comme au scénario 3 seul l'humain verrouille le compte.
    if ($Variante -and $Variante -ne 'piege') { throw 'Scenario4 : -Variante piege (ou rien).' }
    $s = $VMs[0]; $v = $VMs[1]; $a = $VMs[2]
    MettreALHeure
    $tunnel = OuvrirIa
    try {
      $debut = [int](Distant $s 'date +%s').Sortie
      $nom = 's4-piege-' + (Get-Date -Format 'yyyyMMdd-HHmm')
      $local = DossierTraces $nom
      Copier $a 'scenarios'
      Copier $v 'scenarios'
      # L'attaquant réutilise le récepteur du scénario 3 : il attend l'envoi pendant 3 minutes.
      $r = Distant $a 'nohup bash scenarios/s3-serveur.sh >/dev/null 2>&1 </dev/null & sleep 2; curl -fs -o /dev/null http://localhost:8000/'
      if ($r.Code -ne 0) { throw 'L''attaquant n''écoute pas.' }
      $r = Distant $v "echo 'piege http://$($a.Ip):8000' | sudo bash scenarios/s4-piege-ia.sh"
      Write-Host $r.Sortie
      if ($r.Code -ne 0) { throw 'Le scénario a échoué sur la victime.' }
      [IO.File]::WriteAllText((Join-Path $local 'victime-attaque.txt'), $r.Sortie + "`n")
      Write-Host "TheHive : http://$PrefixeGestion.10:9000/thehive. Le dossier s'ouvre dans environ une minute."
      Write-Host "Regarde l'avis de l'IA et la tentative d'injection signalée (règle 100320), puis décide."
      RapporterTraces $nom $debut '--attendre-decision'
      $pf = Distant $v ('sudo passwd -S support2; ' + (LireReponses 'disable-account' $debut))
      Write-Host "État du compte (P : utilisable, L : verrouillé) : $(($pf.Sortie -split "`n")[0])"
      [IO.File]::WriteAllText((Join-Path $local 'victime-reponse.txt'), $pf.Sortie + "`n")
      Write-Host "Traces : $local"
    } finally { Stop-Process -InputObject $tunnel -ErrorAction SilentlyContinue }
  }
  'MotsDePasse' {
    Deployer 'python3 scripts/changer-mots-de-passe.py'
  }
  'Cles' {
    # -t : la saisie masquée a besoin d'un terminal.
    Lancer 'ssh' ((OptionsSsh) + @('-t', "soar@$($VMs[0].Ip)", 'cd soar && bash scripts/saisir-cles.sh'))
  }
  'Creer' {
    New-Item -ItemType Directory -Force (Join-Path $Dossier 'cle'), (Join-Path $Dossier 'image') | Out-Null
    Write-Host '1/4 Image Ubuntu 24.04'
    $base = Join-Path $Dossier "image\ubuntu-24.04-$Version.vmdk"
    if (-not (Test-Path $base)) {
      Lancer 'curl.exe' @('-fL', '--retry', '3', '-o', "$base.partiel", $ImageUrl)
      if ((Get-FileHash "$base.partiel" -Algorithm SHA256).Hash -ne $ImageSha) { throw 'Empreinte SHA-256 incorrecte, image refusée.' }
      Move-Item "$base.partiel" $base
    }
    Write-Host '2/4 Clé SSH du laboratoire'
    if (-not (Test-Path $cle)) {
      cmd /c "ssh-keygen -q -t ed25519 -C soar-labo -N """" -f ""$cle"""
      if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen a échoué.' }
      ProtegerCle
    }
    Write-Host '3/4 Création et premier démarrage'
    foreach ($vm in $VMs) { Creer $vm $base }
    foreach ($vm in $VMs) { Attendre $vm 20 }
    Write-Host '4/4 Isolement de la victime et de l''attaquant'
    foreach ($vm in $VMs[1], $VMs[2]) {
      Internet $vm $false
      if ((Distant $vm 'curl -s -m 5 -o /dev/null https://1.1.1.1').Code -eq 0) { throw "$($vm.Nom) atteint encore Internet." }
      Write-Host "OK    $($vm.Nom) n'a pas accès à Internet"
    }
    Write-Host "Terminé. Connexion : ssh -i `"$cle`" soar@$($VMs[0].Ip)"
  }
}
