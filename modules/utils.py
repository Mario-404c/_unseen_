import shutil, subprocess, sys
import time, os, requests, json, secrets, random, questionary
from questionary import Choice
from . import lang

verbose = False
avvio_tempuser = False

COLORI = {
    "rosso": "\033[31m",
    "verde": "\033[32m",
    "giallo": "\033[33m",
    "blu": "\033[34m",
    "magenta": "\033[35m",
    "ciano": "\033[36m",
    "bianco": "\033[37m",
}
RESET = "\033[0m"
COLORI_DEFAULT = {
    "NM": "\033[37m",
    "ND": "\033[37m",
    "TM": "\033[37m",
    "TD": "\033[37m",
    "Err": "\033[31m",
    "Warning": "\033[33m \033[1m",
    "Info": "\033[35m",
    "Verbose": "\033[37m",
    "Success": "\033[32m",
    "Login": "\033[34m"
}

colori = COLORI_DEFAULT.copy()

def stampa_logo():
    art=r"""
    +=====================================+
    |   _   _ _ __  ___  ___  ___ _ __    |
    |  | | | | '_ \/ __|/ _ \/ _ \ '_ \   |
    |  | |_| | | | \__ \  __/  __/ | | |  |
    |   \__,_|_| |_|___/\___|\___|_| |_|  |
    +=====================================+
    """
    print("\033[34m", art, "\033[0m")

def print_information(Nome, ip_pubblico, porta_pubblica, tipo_nat, ip_privato, porta):
    print(lang.t("pinfo_logged_as", Nome=Nome))        
    print(lang.t("pinfo_address", ip_pubblico=ip_pubblico, porta_pubblica=porta_pubblica, tipo_nat=tipo_nat))
    print(lang.t("pinfo_private_address", ip_privato=ip_privato, porta=porta))
    print(lang.t("pinfo_algorithm"))

def seleziona_porta():
    A = True
    while A == True:
        indirizzo = input(lang.t("select_port"))
        if indirizzo.isdigit() and 1024 < int(indirizzo) < 65536:
            risposta = input(lang.t("port_confirm"))
            if risposta.lower() == "y" or risposta.lower() == "s":
                A = False
            elif risposta.lower() == "n":
                A = True
            else:
                print(lang.t("confirm_fail"))
        else:
            print(lang.t("select_port_err"))
    return indirizzo

def seleziona_nome(Retry):
    B = True
    if Retry == True:
        Nome = input(lang.t("Re-insert_name"))
    else:
        while B:
            Nome = input(lang.t("insert_name"))
            risposta = input(lang.t("insert_name_confirm", Nome=Nome))
            if risposta.lower() == "y" or risposta.lower() == "s":
                B = False
            elif risposta.lower() == "n":
                print(lang.t("insert_name_wrong"))
            else:
                print(lang.t("confirm_fail"))
            
    return Nome

def memorizza(nome, porta, fingerprint, verbose, avvio_tempuser, colors, lingua, File_esiste, Tempfile_esiste, config_path, tempconfig_path, tempuser):

    if tempuser == False:  
        if File_esiste == True:
            nome_M, porta_M, fingerprint_M, verbose_M, avvio_tempuser_M, colors_M, lingua_M = leggi(config_path)
        else:
            nome_M, porta_M, fingerprint_M, verbose_M, avvio_tempuser_M, colors_M, lingua_M = "default", 12345, "undefined", False, False, None, "en"
    else:
        if Tempfile_esiste == True:
            nome_M, porta_M, fingerprint_M, verbose_M, avvio_tempuser_M, colors_M, lingua_M = leggi(tempconfig_path)
        else:
            nome_M, porta_M, fingerprint_M, verbose_M, avvio_tempuser_M, colors_M, lingua_M = "default", 12345, "undefined", False, False, None, "en"
    
    
    if nome == "-":
        nome = nome_M
    if porta == "-":
        porta = porta_M
    if fingerprint == "-":
        fingerprint = fingerprint_M
    if verbose == "-":
        verbose = verbose_M
    if avvio_tempuser == "-":
        avvio_tempuser = avvio_tempuser_M
    if colors == "-":
        colors = colors_M
    if lingua == "-":
        lingua = lingua_M
        
    config = {
        "nome": nome,
        "porta": porta,
        "fingerprint": fingerprint,
        "verbose": verbose,
        "avvio_tempuser": avvio_tempuser,
        "colors": colors,
        "lang": lingua,
        "timestamp": time.time(),
    }
    
    if tempuser == True:
        with open(tempconfig_path, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
    else:
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        
    print(lang.t("data_saved"))


def leggi(config_path):
    
    with open(config_path, encoding="utf-8") as f:
        config = json.load(f)
        
        nome = config["nome"]
        porta = config["porta"]
        fingerprint = config["fingerprint"]
        verbose = config["verbose"]
        avvio_tempuser = config["avvio_tempuser"]
        colors = config["colors"]
        lingua = config["lang"]

    return nome, porta, fingerprint, verbose, avvio_tempuser, colors, lingua

def ceck_nome(Nome):
    payload = {
        "user": Nome,
        "ip": "",
        "porta": "",
        "fingerprint": "",
        "tipo": "ceck"
        }
        
    response = requests.get(url = "http://mario404c.altervista.org/Secchat/ceck_username.php", params = payload)
    return response.text # OK / exists,ip,porta,fingerprint

def ceck_indirizzo(ip, porta):
    payload = {
        "user": "",
        "ip": ip,
        "porta": porta,
        "fingerprint": "",
        "tipo": "ceck_addr"
        }
        
    response = requests.get(url = "http://mario404c.altervista.org/Secchat/ceck_username.php", params = payload)

    return response.text # OK / exists,username,fingerprint

def memorizza_altervista(Nome, indirizzo, porta, fingerprint):
    payload = {
        "user": Nome,
        "ip": indirizzo,
        "porta": porta,
        "fingerprint": fingerprint,
        "tipo": "send"
        }
        
    response = requests.get(url = "http://mario404c.altervista.org/Secchat/ceck_username.php", params = payload)
    return response.text

def y_n(domanda):
    esci = False
    while esci == False:
        print(domanda)
        risposta = input()
        if risposta.lower() == "y" or risposta.lower() == "n":
            esci = True
        else:
            os.system("cls" if os.name == "nt" else "clear")
            print(lang.t("invalid_answer"))
    return risposta.lower()

def known_hosts(richiesta, ricerca, new_username, new_ip, new_port, new_fingerprint, base_dir):
    path = os.path.join(base_dir, "known_hosts.json")
    with open(path, "r", encoding="utf-8") as f:
        dati = json.load(f)
    
    if richiesta == "exists?":
        if ":" in ricerca:
            ip, porta = ricerca.split(":", 1)
            for h in dati:
                if ip == h["ip"] and str(porta) == str(h["porta"]):
                    username = h["nome"]
                    fingerprint = h["fingerprint"]
                    return username, ip, porta, fingerprint
        else:
            username = ricerca
            for h in dati:
                if username == h["nome"]:
                    ip = h["ip"]
                    porta = h["porta"]
                    fingerprint = h["fingerprint"]
                    return username, ip, porta, fingerprint

                
        return None, None, None, None
                
    elif richiesta == "load":
        load = {
            "nome":new_username,
            "ip":new_ip,
            "porta":new_port,
            "fingerprint":new_fingerprint
        }
        dati.append(load)
        
        with open(path, "w", encoding="utf-8") as f:
            json.dump(dati, f, indent=2, ensure_ascii=False)
        return "OK"
    
def crea_tempuser():
    nome = f"User-{secrets.token_hex(4)}"
    porta_locale = random.randint(1025, 49151)
    password = secrets.token_hex(16)
    
    return nome, porta_locale, password

async def change_configs(File_esiste, config_path, base_dir, tempconfig_path, tempuser, Tempfile_esiste):
    global colori, verbose, avvio_tempuser
    nome = porta = fingerprint = verbose_n = avvio_tempuser_n = colori_n = lingua_n = "-"
    
    while True:
        scelta = await questionary.select(
        lang.t("menu_settings"),
        choices=[
            Choice(lang.t("config_verbose"), value=1),
            Choice(lang.t("config_port"), value=2),
            Choice(lang.t("config_customize"), value=3),
            Choice(lang.t("config_tempuser"), value=4),
            Choice(lang.t("config_lang"), value=5),
            Choice(lang.t("config_set_default"), value=6),
            Choice([("fg:ansired bold", lang.t("config_destroy_data"))], value=7),
            Choice(lang.t("config_exit"), value=8),
            ],
        ).ask_async()
        
        if scelta == 1:
            if verbose == True:
                print("\033[1;33m True \033[0m")
            else:
                print("\033[1;33m False \033[0m")
                
            s = await questionary.select( "Verbose: ",
                choices=[
                    Choice("True", value=1),
                    Choice("False", value=2),
                ], ).ask_async()
            if s == 1:
                verbose_n = True
                verbose = True
            elif s == 2:
                verbose_n = False
                verbose = False

        elif scelta == 2:
            porta = seleziona_porta()
            
        elif scelta == 3:
            tipo_messaggio = await questionary.select(lang.t("config_c_select"),
                choices=[
                    Choice(lang.t("config_p_sender_name"), value = "NM"),
                    Choice(lang.t("config_p_recipent_name"), value = "ND"),
                    Choice(lang.t("config_p_sender_text"), value = "TM"),
                    Choice(lang.t("config_p_recipient_name"), value = "TD"),
                    Choice(lang.t("config_p_error"), value = "Err"),
                    Choice(lang.t("config_p_warning"), value = "Warning"),
                    Choice(lang.t("config_p_info"), value = "Info"),
                    Choice(lang.t("config_p_verbose"), value = "Verbose"),
                    Choice(lang.t("config_p_success"), value = "Success"),
                    Choice(lang.t("config_p_login"), value = "Login"),
                ], ).ask_async()
            
            colore = await questionary.select(lang.t("config_c_c"),
                choices=[
                    Choice([("fg:ansired", lang.t("red"))], value="\033[31m"),
                    Choice([("fg:ansigreen", lang.t("green"))], value="\033[32m"),
                    Choice([("fg:ansiyellow", lang.t("yellow"))], value="\033[33m"),
                    Choice([("fg:ansiblue", lang.t("blue"))], value="\033[34m"),
                    Choice([("fg:ansimagenta", lang.t("magenta"))], value="\033[35m"),
                    Choice([("fg:ansicyan", lang.t("ciano"))], value="\033[36m"),
                    Choice([("fg:ansiwhite", lang.t("white"))], value="\033[37m"),
                    
                    Choice([("fg:ansired bold", lang.t("bold_red"))], value="\033[31m \033[1m"),
                    Choice([("fg:ansigreen bold", lang.t("bold_green"))], value="\033[32m \033[1m"),
                    Choice([("fg:ansiyellow bold", lang.t("bold_yellow"))], value="\033[33m \033[1m"),
                    Choice([("fg:ansiblue bold", lang.t("bold_blue"))], value="\033[34m \033[1m"),
                    Choice([("fg:ansimagenta bold", lang.t("bold_magenta"))], value="\033[35m \033[1m"),
                    Choice([("fg:ansicyan bold", lang.t("bold_ciano"))], value="\033[36m \033[1m"),
                    Choice([("fg:ansiwhite bold", lang.t("bold_white"))], value="\033[37m \033[1m"),
                ], ).ask_async()
            
            colori_n = colori
            colori_n[tipo_messaggio] = colore
            colori = colori_n
            
        elif scelta == 4:
            if avvio_tempuser == True:
                print("\033[1;33m True \033[0m")
            else:
                print("\033[1;33m False \033[0m")
                
            s = await questionary.select( lang.t("config_tempuser_confirm"),
                choices=[
                    Choice("True", value=1),
                    Choice("False", value=2),
                ], ).ask_async()
            if s == 1:
                avvio_tempuser_n = True
                avvio_tempuser = True
            elif s == 2:
                avvio_tempuser_n = False
                avvio_tempuser = False
        
        elif scelta == 5:
            s = await questionary.select( lang.t("config_l_select"),
                choices=[
                    Choice("Italiano", value=1),
                    Choice("English", value=2),
                    Choice("Español", value=3),
                    Choice("日本語", value=4),
                ], ).ask_async()
            if s == 1:
                lang.set_lingua("it")
                lingua_n = "it"
            elif s == 2:
                lang.set_lingua("en")
                lingua_n = "en"
            elif s == 3:
                lang.set_lingua("es")
                lingua_n = "es"
            elif s == 4:
                lang.set_lingua("ja")
                lingua_n = "ja"
                
        elif scelta == 6:
            s = await questionary.select(lang.t("reset_default_confirm"),
                choices=[ Choice("y", value=1), Choice("n", value=2),], ).ask_async()
            if s == 1:
                verbose_n = False
                avvio_tempuser_n = False
                colori_n = COLORI_DEFAULT
                
        elif scelta == 7:
            r = y_n(lang.t("destroy_data_confirm"))
            if r == "y":
                keys_dir = os.path.join(base_dir, "modules", "keys")
                subprocess.run(["gpgconf", "--homedir", keys_dir, "--kill", "gpg-agent"],
                            capture_output=True)
                shutil.rmtree(keys_dir, ignore_errors=True)

                if os.path.isdir(keys_dir) and os.listdir(keys_dir):
                    cprint(lang.t("destroy_data_fail"), "Err")
                    continue

                os.makedirs(keys_dir, exist_ok=True)

                open(config_path, "w").close()
                for nome_file in ("known_hosts.json", "tempkeys.json"):
                    with open(os.path.join(base_dir, "json", nome_file), "w", encoding="utf-8") as f:
                        json.dump([], f)

                sys.stdout.flush()
                os._exit(0)
                    
        elif scelta == 8:
            break
        
        memorizza(nome, porta, fingerprint, verbose_n, avvio_tempuser_n, colori_n, lingua_n, File_esiste, Tempfile_esiste, config_path, tempconfig_path, tempuser)

def vprint(*args, **kwargs):
    if verbose == True:
        print(colori["Verbose"], *args, RESET, **kwargs)

def cprint(testo, tipo, **kwargs):
    print(colori[tipo], testo, RESET, **kwargs)
    
def ceck_files(gpg, base_dir):
    
    # Creo file se non esistono
    for n in ("tempkeys.json", "known_hosts.json"):
        percorso = os.path.join(base_dir, "json", n)
        if not os.path.exists(percorso) or os.path.getsize(percorso) == 0:
            with open(percorso, "w", encoding="utf-8") as f:
                json.dump([], f)
    
    # Elimino tempusers:
    with open(os.path.join(base_dir, "json", "tempkeys.json"), "r") as f:
        tempkeys = json.load(f)
        for k in tempkeys:
            priv = gpg.delete_keys(k["fingerprint"], secret=True, expect_passphrase=False)
            pub = gpg.delete_keys(k["fingerprint"])
        with open(os.path.join(base_dir, "json", "tempkeys.json"), "w") as f:
            json.dump([], f)
            tempkeys = []
    return tempkeys