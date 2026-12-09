import time, sys, json, os, stun, socket, tempfile, subprocess, getpass, questionary
import gnupg
from questionary import Choice
from prompt_toolkit import PromptSession
from prompt_toolkit.patch_stdout import patch_stdout
import asyncio
from modules import network, gossip, utils, lang

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
session = PromptSession()

KEYS_DIR = os.path.join(BASE_DIR, "modules", "keys")
os.makedirs(KEYS_DIR, mode=0o700, exist_ok=True)
gpg = gnupg.GPG(gnupghome=KEYS_DIR)
subprocess.run(["gpgconf", "--homedir", os.path.join(BASE_DIR,"modules", "keys"), "--kill", "gpg-agent"])
config_path = os.path.join(BASE_DIR, "json", "config.json")
tempconfig_path = os.path.join(BASE_DIR, "json", "tempconfig.json")
peers = []

tempkeys = utils.ceck_files(gpg, BASE_DIR)

async def main():
    utils.stampa_logo()
    File_esiste = False
    Tempfile_esiste = False
    Alg = "pgp"
    tempuser = False
    
    if os.path.exists(config_path) and os.path.getsize(config_path) > 0:
        File_esiste = True
        Nome, porta, fingerprint, utils.verbose, utils.avvio_tempuser, utils.colori, lang.LINGUA = utils.leggi(config_path)
    
    if os.path.exists(tempconfig_path) and os.path.getsize(tempconfig_path) > 0:
        Tempfile_esiste = True
    
    ip_privato = None 
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip_privato, _ = s.getsockname()
    except Exception as e:
        print(lang.t("local_ip_err", e=e))
    
    tipo_nat, ip_pubblico, porta_pubblica = stun.get_ip_info(
        stun_host="stun.l.google.com", stun_port=19302
    )
    richieste_in_attesa = []

    if utils.avvio_tempuser == False:
        scelta = await questionary.select(
        "Login",
        choices=[
            *([Choice(lang.t("l_menu_login"), value=1)] if File_esiste else []),
            Choice(lang.t("l_menu_register"), value=2),
            Choice(lang.t("l_menu_tempuser"), value=3),
            ],
        ).ask_async()
    elif utils.avvio_tempuser == True:
        scelta = 3

    # Tempuser
    if scelta == 3:
        tempuser = True
        if Tempfile_esiste:
            x, x, x, utils.verbose, utils.avvio_tempuser, utils.colori, lang.LINGUA = utils.leggi(tempconfig_path)
            
        Nome, porta, password = utils.crea_tempuser()
        input_data = gpg.gen_key_input(
            name_real= Nome,
            name_email='Talk@secure.com',
            passphrase=password,
            key_type='RSA',
            key_length=2048,
            )
        key = gpg.gen_key(input_data)
        if not key.fingerprint:
            print(lang.t("key_gen_err"))
            sys.exit(1)
        fingerprint = key.fingerprint
        chiave_pubblica = gpg.export_keys(key.fingerprint)
        me = {
            "fingerprint": fingerprint,
            "timestamp": time.time()
            }
        tempkeys.append(me)
        with open(os.path.join(BASE_DIR, "json", "tempkeys.json"), "w") as f:
            json.dump(tempkeys, f, indent=2)
        utils.memorizza(Nome, porta, fingerprint, True, False, utils.colori, lang.LINGUA, File_esiste, Tempfile_esiste, config_path, tempconfig_path, tempuser)
        
    # Login
    if scelta == 1 and File_esiste == True:
        passw = False
        t = 3
        while passw == False:
            utils.cprint(lang.t("login_password", Nome=Nome), "Login")
            password = getpass.getpass()
            result = gpg.sign(
                "test",
                keyid=fingerprint,
                passphrase=password,
                extra_args=['--pinentry-mode', 'loopback']
            )
            if result.status != 'signature created' or not result.data:
                if t == 0:
                    utils.cprint(lang.t("login_password_max_tries"), "Err")
                    sys.exit()
                print(lang.t("login_password_wrong", t=t))
                t = t - 1
            else:
                utils.cprint(lang.t("login_right_password"), "Success")
                chiave_pubblica = gpg.export_keys(fingerprint)
                passw = True

    # Nuovo utente
    if scelta == 2:
        Nome_disponibile = False
        retry = False
        while Nome_disponibile == False:
            Nome = utils.seleziona_nome(retry)
            esito = utils.ceck_nome(Nome)
            if esito == "OK":
                utils.cprint(lang.t("available_name"), "Success")
                Nome_disponibile = True
            elif esito.split(",", 3)[0] == "exists":
                utils.cprint(lang.t("not_available_name"), "Info")
                retry = True
        
        porta = utils.seleziona_porta()
        
        os.system("cls" if os.name == "nt" else "clear")
        while True:
            password = getpass.getpass(lang.t("register_password"))
            controllo = getpass.getpass(lang.t("register_password_2"))
            if password == controllo:
                break
            else:
                os.system("cls" if os.name == "nt" else "clear")
                utils.cprint(lang.t("register_password_different"), "Err")

        utils.vprint(lang.t("key_gen"))
        input_data = gpg.gen_key_input(
            name_real= Nome,
            name_email='Talk@secure.com',
            passphrase=password,
            key_type='RSA',
            key_length=4096,
            )
        key = gpg.gen_key(input_data)
        if not key.fingerprint:
            utils.cprint(lang.t("key_gen_fail"), "Err")
            sys.exit(1)
        fingerprint = key.fingerprint
        chiave_pubblica = gpg.export_keys(key.fingerprint)
        print(lang.t("fingerprint_show", fingerprint=fingerprint))
        ris = utils.y_n(lang.t("pub_key_ask"))
        if ris == "y":
            print(chiave_pubblica)
        
        esito = utils.memorizza_altervista(Nome, ip_pubblico, porta_pubblica, fingerprint)
        if esito == "done":
            utils.vprint(lang.t("auth_success"))
        else:
            utils.cprint(lang.t("auth_err"), "Err")
                
        utils.memorizza(Nome, porta, fingerprint, True, False, utils.colori, lang.LINGUA, File_esiste, Tempfile_esiste, config_path, tempconfig_path, tempuser)
        input(lang.t("login_done"))

    # Fine login
    
    task_server = asyncio.create_task(gossip.ascolto(porta, peers, richieste_in_attesa, chiave_pubblica, gpg, fingerprint, password, session, Nome, BASE_DIR))
    asyncio.create_task(gossip.ascolta_richieste_webrtc (ip_pubblico, porta_pubblica, Nome, peers, richieste_in_attesa, chiave_pubblica, gpg, fingerprint, password, session, BASE_DIR))
    
    A = True
    while A:
        os.system("cls" if os.name == "nt" else "clear")
        utils.stampa_logo()
        utils.print_information(Nome, ip_pubblico, porta_pubblica, tipo_nat, ip_privato, porta)
        scelta = await questionary.select(
        "Menù chat",
        choices=[
            Choice(lang.t("menu_contact_peer"), value=1),
            Choice(lang.t("menu_wait_connection"), value=2),
            Choice(lang.t("menu_wiew_khosts"), value=3),
            Choice(lang.t("menu_settings"), value=4),
            Choice(lang.t("menu_exit"), value=5)
            ],
        ).ask_async()
        
        if scelta == 1:
            os.system("cls" if os.name == "nt" else "clear")
            utils.print_information(Nome, ip_pubblico, porta_pubblica, tipo_nat, ip_privato, porta)
            
            ricerca = await asyncio.to_thread(input, lang.t("search_peer"))
            procedi, bypass_auth_username = False, False
            username_target, ip_destinazione, porta_destinazione, fingerprint_destinatario = utils.known_hosts("exists?", ricerca, None, None, None, None, BASE_DIR)
            
            if username_target != None:
                utils.vprint(lang.t("host_in_khosts"))
                procedi = True
            else:
                utils.vprint(lang.t("host_not_in_khosts"))
                ip_destinazione, porta_destinazione, username_target, fingerprint_destinatario = None, None, None, None
                if ":" in ricerca:
                    ip_destinazione, porta_destinazione = ricerca.split(":", 1)
                    utils.vprint(lang.t("search_address", ricerca=ricerca))
                    response = utils.ceck_indirizzo(ip_destinazione, porta_destinazione)
                    if response == "OK":
                        ris = utils.y_n(lang.t("address_not_verified_ask"))
                        if ris == "y":
                            procedi = True
                            bypass_auth_username = True
                    elif response.split(",", 2)[0] == "exists":
                        trash, username_target, fingerprint_destinatario = response.split(",", 3)
                        procedi = True
                else:
                    username_target = ricerca
                    utils.vprint(lang.t("search_username", username_target=username_target))
                    response = utils.ceck_nome(username_target)
                    if response == "OK":
                        ris = utils.y_n(lang.t("name_not_verified_ask"))
                        if ris == "y":
                            procedi = True
                            bypass_auth_username = True
                    elif response.split(",", 3)[0] == "exists":
                        trash, ip_destinazione, porta_destinazione, fingerprint_destinatario = response.split(",", 3)
                        procedi = True
            
            if procedi == True:
                if ip_destinazione != None:
                    utils.vprint(lang.t("username_found", username_target=username_target))
                    utils.vprint(lang.t("address_linked", ip_destinazione=ip_destinazione, porta_destinazione=porta_destinazione))
                    utils.vprint(lang.t("fingerprint_linked", fingerprint_destinatario=fingerprint_destinatario))
                
                try:
                    utils.vprint(lang.t("direct_connection_try"))
                    await network.tenta_connessione_diretta(ip_destinazione, porta_destinazione, Nome, Alg, chiave_pubblica, fingerprint, gpg, password, session, username_target, fingerprint_destinatario, bypass_auth_username, BASE_DIR)
                        
                except(ConnectionRefusedError, ConnectionResetError, asyncio.TimeoutError, OSError, ValueError):
                    utils.vprint(lang.t("direct_connection_fail"))
                    if username_target != None:
                        ricerca = username_target
                    else:
                        ricerca = ip_destinazione + ":" + str(porta_destinazione)
                    try:
                        await network.tenta_connessione_webRTC(ip_pubblico, porta_pubblica, Nome, ricerca, peers, richieste_in_attesa, chiave_pubblica, gpg, fingerprint, password, session, Alg, username_target, fingerprint_destinatario, bypass_auth_username, BASE_DIR)
                    except Exception as e:
                        utils.cprint(lang.t("webrtc_fail", e=e), "Err")
                except Exception as e:
                    utils.cprint(lang.t("connecton_fail", e=e), "Err")

        frase = lang.t("listening", porta=porta)
        if scelta == 2:
            utils.print_information(Nome, ip_pubblico, porta_pubblica, tipo_nat, ip_privato, porta)
            Contatto = False
            while(Contatto == False):
                if richieste_in_attesa:
                    os.system("cls" if os.name == "nt" else "clear")
                    richiesta_dal_menu = richieste_in_attesa[0]
                    B = True
                    while B:
                        risposta = utils.y_n(lang.t("accept?"))
                        if risposta == "y":
                            richiesta_dal_menu["decisione"] = "ACCETTATA"
                            A = False
                            B = False
                            Contatto = True
                            
                        elif risposta == "n":
                            richiesta_dal_menu["decisione"] = "RIFIUTATA"
                            B = False
                            input(lang.t("conn_refused"))
                            richieste_in_attesa.pop(0)
                            os.system("cls" if os.name == "nt" else "clear")

                else:
                    os.system("cls" if os.name == "nt" else "clear")
                    utils.print_information(Nome, ip_pubblico, porta_pubblica, tipo_nat, ip_privato, porta)
                    frase = frase + "."
                    print(frase)
                    await asyncio.sleep(2)
                    
        if scelta == 3:
            with open(os.path.join(BASE_DIR, "json", "known_hosts.json"), "r") as f:
                known_hosts = json.load(f)
            if known_hosts != []:
                for h in known_hosts:
                    print(h["nome"], " - ", h["fingerprint"])
            else:
                utils.cprint(lang.t("no_khosts"), "Warning")
                
        if scelta == 4:
            os.system("cls" if os.name == "nt" else "clear")
            await utils.change_configs(File_esiste, config_path, BASE_DIR, tempconfig_path, tempuser, Tempfile_esiste)
            
        if scelta == 5:
            task_server.cancel()
            break

    await task_server

asyncio.run(main())