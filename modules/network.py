import os, time
import base64, json, string, secrets
from aiortc import RTCPeerConnection, RTCSessionDescription, RTCConfiguration, RTCIceServer
import tempfile, gnupg
from . import gossip
from . import utils, lang
from prompt_toolkit import PromptSession
from prompt_toolkit.patch_stdout import patch_stdout
import asyncio
import requests

config = RTCConfiguration(iceServers=[RTCIceServer(urls="stun:stun.l.google.com:19302")])
link_invio_dati = "http://mario404c.altervista.org/Secchat/ricevi.php"
link_richiesta_dati = "http://mario404c.altervista.org/Secchat/invia.php"

# ----------------- FUNZIONI SOCKET -----------------

async def invia_messaggio(writer, testo):
    dati = testo.encode('utf-8')
    writer.write(len(dati).to_bytes(4, 'big') + dati)
    await writer.drain()
    
async def ricevi_messaggio(reader):
    lunghezza_bytes = await reader.readexactly(4)
    lunghezza = int.from_bytes(lunghezza_bytes, 'big')
    testo = (await reader.readexactly(lunghezza)).decode('utf-8')
    return testo

async def handshake_connessione(reader, writer, Nome, Alg, chiave_pubblica, fingerprint, gpg, password, session, ip_destinazione, porta_destinazione, username_target, fingerprint_destinatario, bypass_ceck_user, base_dir):
    writer.write("CHAT_REQUEST".encode())
    await writer.drain()
    utils.vprint(lang.t("sent_chat_request", ip_destinazione=ip_destinazione))

    data = await ricevi_messaggio(reader)
    if(data == "OK_CHAT"):                     # Ricezione risposta | Client <-- Server

        await invia_messaggio(writer, Nome)                            # Invio Nome | Client --> Server

        Nome_ricevuto = await ricevi_messaggio(reader)                  # ricezione Nome | Client <-- Server
        
        await invia_messaggio(writer, fingerprint)            # Invio Fingerprint | Client --> Server

        fingerprint_ricevuto = await ricevi_messaggio(reader)                  # ricezione Fingerprint | Client <-- Server

        esito = await ricevi_messaggio(reader)                  # Ricezione esito | Client <-- Server

        # Autenticazione lato server
        ceck1 = False
        ceck2 = False
        if bypass_ceck_user == False:
            if fingerprint_ricevuto == fingerprint_destinatario and Nome_ricevuto == username_target:
                Nome_server = username_target
                utils.vprint(lang.t("answerer_verified", username_target=username_target, fingerprint_destinatario=fingerprint_destinatario))
                ceck1 = True
            else:
                utils.cprint(lang.t("answerer_not_verified", Nome_ricevuto=Nome_ricevuto), "Err")
                writer.close()
                return
        else:
            utils.vprint(lang.t("skipping_ceck_answerer", Nome_ricevuto=Nome_ricevuto))
            Nome_server = Nome_ricevuto
            ceck1 = True

        if esito == "ACCEPTED" and ceck1 == True:
            utils.cprint(lang.t("answerer_conn_accepted", Nome_server=Nome_server, ip_destinazione=ip_destinazione, porta_destinazione=porta_destinazione), "Success")
            
            await invia_messaggio(writer, Alg)                  # Invio Alg | Client --> Server
            
            alg_server = await ricevi_messaggio(reader)          # Ricezione esito | Client <-- Serverù
            
            if(alg_server == "ALG_MISMATCH"):
                utils.cprint(lang.t("answerer_alg_mismatch", Nome_server=Nome_server), "Err")
                writer.close()
                await writer.wait_closed()
                return
            utils.vprint(lang.t("answerer_alg_match", Nome_server=Nome_server))
            
            gpg_sessione = None
            fingerprint_server = None
            if (alg_server == "OK_ALG"):
                
                utils.vprint(lang.t("pub_key_exchange"))

                await invia_messaggio(writer, chiave_pubblica)         # Invio chiave pubblica

                chiave_pubblica_server = await ricevi_messaggio(reader) #Ricezione chiave pubblica

                cartella_temp = tempfile.TemporaryDirectory()
                gpg_sessione = gnupg.GPG(gnupghome=cartella_temp.name)
                risultato_import = gpg_sessione.import_keys(chiave_pubblica_server)
                risultato_import = gpg_sessione.import_keys(chiave_pubblica_server)
                if not risultato_import.fingerprints:
                    utils.cprint(lang.t("pub_key_import_err"), "Err")
                    writer.close()
                    return
                fingerprint_server = risultato_import.fingerprints[0]

                if fingerprint_server != fingerprint_ricevuto:
                    utils.cprint(lang.t("fingerprint_mismatch"), "Err")
                    writer.close()
                    return

                # Autenticazione con firma:
                alf = string.ascii_letters  # tutte le lettere: a-z e A-Z
                frase_casuale = ''.join(secrets.choice(alf) for _ in range(32))
                
                await invia_messaggio(writer, frase_casuale)                  # Invio frase casuale | Client --> Server

                frase_casuale_ricevuta = await ricevi_messaggio(reader)                 # ricezione frase casuale | Client <-- Server

                firma = gpg.sign(
                    frase_casuale_ricevuta,
                    keyid=fingerprint,
                    passphrase=password,
                    extra_args=['--pinentry-mode', 'loopback']
                )
                
                await invia_messaggio(writer, str(firma))       # Invio firma | Client ----> Server

                firma_server = await ricevi_messaggio(reader)
                
                risultato = gpg_sessione.verify(str(firma_server))
                contenuto = gpg_sessione.decrypt(str(firma_server))
                testo_firmato = str(contenuto).strip()

                if risultato.valid and risultato.fingerprint == fingerprint_server and testo_firmato == frase_casuale:
                    utils.vprint(lang.t("answerer_auth_success", Nome_server=Nome_server))
                    ceck2 = True
                else:
                    utils.cprint(lang.t("answerer_auth_fail", Nome_server=Nome_server), "Err")
            
                    
            if ceck2 == True:
                utils.cprint(lang.t("answerer_conn_success", Nome_server=Nome_server), "Success")
                x, x, x, x = utils.known_hosts("exists?", Nome_server, None, None, None, None, base_dir)
                if x == None:
                    utils.known_hosts("load", None, Nome_server, ip_destinazione, porta_destinazione, fingerprint_server, base_dir)
                
                asyncio.create_task(ricevi(reader, writer, Nome_server, Alg,  gpg, password))
                await invia_async(reader, writer, Alg, gpg_sessione, fingerprint_server, session)
                A = False
            else:
                utils.cprint(lang.t("exit"), "Warning")
                writer.close()
                
        elif esito == "REFUSED":
            utils.cprint(lang.t("answerer_conn_refused", ip_destinazione=ip_destinazione, porta_destinazione=porta_destinazione), "Warning")
            writer.close()
            
        else:
            writer.close()
            
    else:
        utils.cprint(lang.t("answerer_conn_err", ip_destinazione=ip_destinazione, porta_destinazione=porta_destinazione), "Err")



async def ricevi(reader, writer, NomeCli, Alg, gpg, password):
    while True:
        try:
            data = await ricevi_messaggio(reader)
                
            if not data:
                utils.cprint(lang.t("server_conn_closed"), "Err")
                break
            
            else:
                chiper = data
                if Alg.lower() =="pgp":
                    risultato = gpg.decrypt(chiper, passphrase=password)
                    if risultato.ok:
                        chiaro = risultato.data.decode("utf-8")
                    else:
                        utils.cprint(lang.t("decrypt_err", risultato=risultato), "Warning")
                        continue
                    
                print(NomeCli, ": ", chiaro)
        
        except asyncio.IncompleteReadError: 
            utils.cprint(lang.t("offerer_disconnected", NomeCli=NomeCli), "Warning")
            break
        
        except Exception as e:
            utils.cprint(lang.t("receive_err", e=e), "Err")
            break


async def invia_async(reader, writer, Alg, gpg_sessione, fingerprint_client, session):
    with patch_stdout():  
        while True:
            try:
                chiaro = await session.prompt_async("Tu: ")
            except (EOFError, KeyboardInterrupt):
                utils.cprint(lang.t("user_interrupt"), "Warning")
                break
            if Alg.lower() =="pgp":
                risultato = gpg_sessione.encrypt(chiaro, recipients=[fingerprint_client], always_trust=True)
                if risultato.ok:
                    chiper = str(risultato)
                else:
                    utils.cprint(lang.t("encryption_err", risultato=risultato), "Err")
                    continue
            await invia_messaggio(writer, chiper)
            
# ============================== webRTC ===================================
async def tenta_connessione_webRTC(indirizzo, porta, Nome, ricerca, peers, richieste_in_attesa, chiave_pubblica, gpg, fingerprint, password, session, Alg, username_target, fingerprint_destinatario, bypass_ceck_user, base_dir):

    pc = RTCPeerConnection(configuration = config)
    channel = pc.createDataChannel("canale")
    reader, writer = gossip.crea_reader_writer(channel, peername=None)

    canale_aperto = asyncio.Event()
    if channel.readyState == "open":
        canale_aperto.set()

    @channel.on("open")
    def on_open():
        canale_aperto.set()
    
    @pc.on("connectionstatechange")
    def on_state_change():
        return pc.connectionState
    
    @pc.on("iceconnectionstatechange")
    def on_ice_state():
        utils.vprint("ICE connection state:", pc.iceConnectionState)

    @pc.on("icegatheringstatechange")
    def on_gathering_state():
        utils.vprint("ICE gathering state:", pc.iceGatheringState)
    
    offer = await pc.createOffer()
    await pc.setLocalDescription(offer)
    while pc.iceGatheringState != "complete":
        await asyncio.sleep(0.1)
    sdp_da_inviare = pc.localDescription.sdp    # contenuto SDP
    tipo_da_inviare = pc.localDescription.type  # "offer" oppure "answer"
    dati = json.dumps({"sdp": sdp_da_inviare, "type": tipo_da_inviare})
    blob_offerta = base64.b64encode(dati.encode()).decode() # codifica base64
    
    payload = {
        "id": Nome,
        "ip": indirizzo,
        "porta": porta,
        "blob": blob_offerta,
        "target": ricerca,
        "timestamp": "ask",
        "type": "request"
        }
    
    await asyncio.to_thread(requests.get, link_invio_dati, params=payload)
    
    
    A = True
    while A == True:
        await asyncio.sleep(2)
        response = (await asyncio.to_thread(requests.get, link_richiesta_dati)).text
        Peers = response.splitlines()
        for riga in Peers:
            if not riga.strip():
                continue
            Peer = riga.split(",")
            if len(Peer) < 7:
                continue
            stringa = str(indirizzo) + ":" + str(porta)
            if(Peer[4] == Nome or Peer[4] == stringa):
                if(Peer[6] == "answer"):
                    utils.vprint(lang.t("answerer_req_accept", Peer=Peer))
                    ip_destinazione = Peer[1]
                    porta_destinazione = Peer[2]
                    blob_answerer = Peer[3]
                    A = False
    
    dati = json.loads(base64.b64decode(blob_answerer).decode()) # decodifica sdp ricevuto da base64 ad ascii
    sdp_ricevuto = dati["sdp"]
    tipo_ricevuto = dati["type"]                                            # forse si puo togliere dopo
    remote_desc = RTCSessionDescription(sdp=sdp_ricevuto, type=tipo_ricevuto)
    await pc.setRemoteDescription(remote_desc)
    
    
    try:
        await asyncio.wait_for(canale_aperto.wait(), timeout=15)
    except asyncio.TimeoutError:
        utils.cprint(lang.t("data_channel_closed"), "Err")
        await pc.close()
        return
    
    payload = {
        "id": Nome,
        "ip": indirizzo,
        "porta": porta,
        "blob": "",
        "target": "",
        "timestamp": "",
        "type": "remove"
        }
            
    requests.get(url = link_invio_dati, params = payload)                               # Pulisci server
    
    await handshake_connessione(reader, writer, Nome, Alg, chiave_pubblica, fingerprint, gpg, password, session, ip_destinazione, porta_destinazione, username_target, fingerprint_destinatario, bypass_ceck_user, base_dir)
    
# ============================== webRTC ===================================
    

async def tenta_connessione_diretta(ip_destinazione, porta_destinazione, Nome, Alg, chiave_pubblica, fingerprint, gpg, password, session, username_target, fingerprint_destinatario, bypass_ceck_user, base_dir):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(ip_destinazione, porta_destinazione), timeout=10
    )
    await handshake_connessione(reader, writer, Nome, Alg, chiave_pubblica, fingerprint, gpg, password, session, ip_destinazione, porta_destinazione, username_target, fingerprint_destinatario, bypass_ceck_user, base_dir)