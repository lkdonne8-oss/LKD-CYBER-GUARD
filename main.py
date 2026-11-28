
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from urllib.parse import urlsplit
import ipaddress
import dns.resolver

app = FastAPI(
    title="LKD CYBER GUARD",
    description="Moteur d'analyse défensive des liens Web",
    version="0.2.0"
)

app.mount("/static", StaticFiles(directory="static"), name="static")


class LinkRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)


@app.get("/")
def accueil():
    return FileResponse("static/index.html")


@app.post("/api/analyze")
def analyser_lien(data: LinkRequest):
    lien = data.url.strip()

    if not lien.startswith(("http://", "https://")):
        lien = "https://" + lien

    try:
        adresse = urlsplit(lien)
        domaine = adresse.hostname

        if not domaine:
            return {"erreur": "Adresse invalide"}

        alertes = []

        if adresse.scheme != "https":
            alertes.append("Connexion sans HTTPS")

        if adresse.username or adresse.password:
            alertes.append("Informations utilisateur intégrées dans l'URL")

        if domaine.startswith("xn--") or ".xn--" in domaine:
            alertes.append("Domaine utilisant le format punycode")

        try:
            ipaddress.ip_address(domaine)
            alertes.append("Adresse IP utilisée directement comme hôte")
        except ValueError:
            pass

        if len(domaine) > 40:
            alertes.append("Nom de domaine particulièrement long")

        if len(domaine.split(".")) >= 5:
            alertes.append("Nombre élevé de sous-domaines")

        if len(alertes) >= 3:
            niveau = "ELEVE"
        elif len(alertes) >= 1:
            niveau = "A VERIFIER"
        else:
            niveau = "FAIBLE"

        return {
            "application": "LKD CYBER GUARD",
            "domaine": domaine,
            "niveau_de_risque": niveau,
            "nombre_alertes": len(alertes),
            "alertes": alertes,
            "avertissement": (
                "Analyse indicative : aucun résultat "
                "ne garantit qu'un site est sûr."
            )
        }

    except ValueError:
        return {"erreur": "Impossible d'analyser cette adresse"}

class IPRequest(BaseModel):
    adresse_ip: str = Field(min_length=2, max_length=45)


@app.post("/api/analyze-ip")
def analyser_ip(data: IPRequest):
    adresse = data.adresse_ip.strip()

    try:
        ip = ipaddress.ip_address(adresse)

        if ip.is_loopback:
            categorie = "Boucle locale"
        elif ip.is_link_local:
            categorie = "Lien local"
        elif ip.is_private:
            categorie = "Adresse privée"
        elif ip.is_global:
            categorie = "Adresse publique"
        elif ip.is_multicast:
            categorie = "Multidiffusion"
        elif ip.is_reserved:
            categorie = "Adresse réservée"
        else:
            categorie = "Adresse spéciale"

        return {
            "adresse_ip": str(ip),
            "version": "IPv4" if ip.version == 4 else "IPv6",
            "categorie": categorie,
            "valide": True,
            "avertissement": (
                "La classification indique le type d'adresse, "
                "pas l'identité ni la localisation d'un utilisateur."
            )
        }

    except ValueError:
        return {
            "valide": False,
            "erreur": "Adresse IP invalide. Vérifiez votre saisie."
        }
from fastapi import FastAPI
class DNSRequest(BaseModel):
    domaine: str = Field(min_length=1, max_length=253)


@app.post("/api/analyze-dns")
def analyser_dns(data: DNSRequest):
    domaine = data.domaine.strip().rstrip(".")

    if not domaine:
        return {"erreur": "Veuillez saisir un nom de domaine."}

    def rechercher(type_dns):
        try:
            reponses = dns.resolver.resolve(
                domaine, type_dns, lifetime=3
            )
            return [r.to_text() for r in reponses]

        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return []

        except dns.exception.Timeout:
            return ["Délai de réponse dépassé"]

        except dns.resolver.NoNameservers:
            return ["Serveur DNS indisponible"]

    return {
        "domaine": domaine,
        "A": rechercher("A"),
        "AAAA": rechercher("AAAA"),
        "MX": rechercher("MX"),
        "NS": rechercher("NS"),
        "TXT": rechercher("TXT"),
        "avertissement": (
            "Les résultats DNS sont des informations techniques "
            "et ne garantissent pas la sécurité d'un domaine."
        )
    }
class PhishingRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)


@app.post("/api/analyze-phishing")
def analyser_phishing(data: PhishingRequest):
    adresse = data.url.strip()

    if "://" not in adresse:
        adresse = "https://" + adresse

    try:
        analyse = urlsplit(adresse)
        domaine = analyse.hostname

        if analyse.scheme not in ("http", "https") or not domaine:
            return {
                "valide": False,
                "erreur": "Adresse Web invalide."
            }

        alertes = []
        score = 0

        if analyse.scheme == "http":
            alertes.append("Connexion sans HTTPS")
            score += 1

        if analyse.username or analyse.password:
            alertes.append("Identifiants présents dans l'adresse")
            score += 2

        if "xn--" in domaine.lower():
            alertes.append("Nom de domaine utilisant le format Punycode")
            score += 2

        try:
            ipaddress.ip_address(domaine)
            alertes.append("Adresse IP utilisée comme domaine")
            score += 2
        except ValueError:
            pass

        mots_suspects = [
            "login", "verify", "account", "password",
            "secure", "bank", "payment", "update"
        ]

        mots_trouves = [
            mot for mot in mots_suspects
            if mot in adresse.lower()
        ]

        if mots_trouves:
            alertes.append(
                "Mots pouvant être associés à une tentative de phishing : "
                + ", ".join(mots_trouves)
            )
            score += 1

        if len(adresse) > 150:
            alertes.append("Adresse Web particulièrement longue")
            score += 1

        if len(domaine.split(".")) > 4:
            alertes.append("Nombre élevé de sous-domaines")
            score += 1

        if score >= 4:
            niveau = "RISQUE ÉLEVÉ"
        elif score >= 2:
            niveau = "RISQUE À VÉRIFIER"
        else:
            niveau = "PEU D'INDICES SUSPECTS"

        return {
            "valide": True,
            "url": adresse,
            "domaine": domaine,
            "score_indicatif": score,
            "niveau": niveau,
            "alertes": alertes,
            "avertissement": (
                "Cette analyse repose sur des indices simples. "
                "Elle ne garantit pas qu'un lien est sûr ou dangereux."
            )
        }

    except ValueError:
        return {
            "valide": False,
            "erreur": "Adresse Web invalide."
        }
