# Stale Cookies — idktheCTF 2026
> Challenge web autour d'un cookie de session forgé : la piste du cookie admin mène à une page en cache. Analyse non terminée dans les temps.

**Événement :** idktheCTF 2026 · **Catégorie :** web · **Date :** 2026-12-26

## 1. Reconnaissance

Après les challenges d'ingénierie inverse et d'OSINT, le groupe consacre 30 minutes à un challenge web nommé Stale Cookies.

La carte du challenge **Stale Cookies** indique 100 points, 236 résolutions et l'auteur Halo. L'URL du challenge est `https://idkthectf-stale-cookies.chals.io/`.

![Carte du challenge Stale Cookies avec l'URL et le champ Flag](assets/stale-cookies-carte-challenge.jpg)
*La carte du challenge Stale Cookies : 100 points, 236 résolutions, auteur Halo.*

### Inspection de la page

L'inspection du site commence par la page de connexion. Un message dans la console paraît louche ; après vérification, il s'agit simplement d'une erreur liée à l'extension Grammarly.

Le fichier `robots.txt` du site, consulté à l'adresse `https://idkthectf-stale-cookies.chals.io/robots.txt`, révèle deux chemins : `Disallow: /admin` et `Disallow: /flag`. Le groupe essaie donc `/admin` et `/flag`.

![Page de connexion du challenge et message dans la console lié à Grammarly](assets/stale-cookies-console-grammarly.jpg)
*La page de connexion et le message dans la console, identifié comme venant de l'extension Grammarly.*

![Contenu du fichier robots.txt : Disallow /admin et Disallow /flag](assets/stale-cookies-robots-txt.jpg)
*Le fichier robots.txt : Disallow: /admin et Disallow: /flag.*

## 2. Comprendre le cookie de session

La page /flag ne contient pas le flag, mais une recette qui explique comment le cookie de session est calculé.

La page `/flag` affiche un JSON dont le champ `flag` indique : « Nope, but since you asked nicely, here's how we bake our cookies », avec une `recipe`, une `xor_key`, un `multiplier` et un `modulus`.

La recette est : `cookie = ((int.from_bytes(base64.decode(session_json), 'big') ^ xor_key) * multiplier) % modulus`. Autrement dit, le cookie est construit en encodant le JSON de session en Base64, en convertissant le résultat en entier, en appliquant un XOR avec une clé, en multipliant par un coefficient, puis en réduisant modulo un grand nombre.

![Contenu JSON de la page /flag avec la recette du cookie](assets/stale-cookies-page-flag-json.jpg)
*La page /flag : la « recette » du cookie, avec xor_key, multiplier et modulus.*

![Formule C = ((M XOR K) x A) mod N avec la légende des variables](assets/stale-cookies-formule-cookie.jpg)
*La formule : C = ((M ⊕ K) × A) mod N.*

### Le cookie dans les DevTools

Dans les outils de développement du navigateur, l'onglet Application > Storage > Cookies contient bien un cookie `session` avec une longue valeur encodée.

Dans le chat, le décodage de ce cookie donne le JSON `{ "user": "guest", "admin": false }`. Le cookie contient donc les informations de session, dont le rôle de l'utilisateur.

![Panneau Application > Storage > Cookies des DevTools montrant le cookie session](assets/stale-cookies-devtools-cookie-initial.jpg)
*Les DevTools : le cookie de session « session » dans Application > Storage > Cookies.*

## 3. Forger un cookie admin

L'idée suivant la recette est de modifier le JSON pour s'attribuer le rôle admin, de recoder le cookie avec la formule, puis de le renvoyer au serveur.

Le JSON de session est modifié en `{ "user": "guest", "admin": true }`, puis recodé avec la formule pour produire une nouvelle valeur de cookie. Cette valeur est placée à la place de l'ancienne dans les DevTools, puis la page `/admin` est ouverte avec le cookie modifié.

![Panneau des cookies montrant la valeur du cookie session modifiée](assets/stale-cookies-devtools-cookie-modifie.jpg)
*La nouvelle valeur du cookie de session insérée dans les DevTools.*

La page `/admin` affiche alors une « Secret recipe card » avec un « Kitchen code » : `idk{REDACTED_this_page_is_from_the_cache}`. La soumission de cette chaîne est refusée : le challenge répond **Incorrect**.

![Page Secret recipe card affichant Kitchen code idk{REDACTED_this_page_is_from_the_cache}](assets/stale-cookies-secret-recipe-card.jpg)
*La « Secret recipe card » obtenue avec le cookie admin modifié.*

![Champ Flag de Stale Cookies avec le message Incorrect](assets/stale-cookies-soumission-incorrect.jpg)
*La soumission du Kitchen code est refusée : « Incorrect ».*

## 4. Code source et conclusion

En ouvrant le code source de la page, on trouve un commentaire qui explique le comportement du cache.

Le code source contient le commentaire : `<!-- NaiveCache v0.1: pages are cached by URL. Snapshot taken before the flag was published. -->`. Le cache conserve donc des pages par URL, et le snapshot de la page a été pris avant la publication du flag.

Après cette piste, le chat répète de nombreux messages « En attente de ce message. Cela peut prendre un peu de temps. », puis « Excuses, mon whatsapp plante », et l'analyse s'arrête là. **Je n'ai pas pu terminer dans les temps** : aucun flag valide n'a été trouvé pour ce challenge.

![Commentaire HTML du code source : NaiveCache v0.1, pages cached by URL, snapshot taken before the flag was published](assets/stale-cookies-source-naivecache.jpg)
*Le commentaire du code source : NaiveCache v0.1, pages mises en cache par URL, snapshot pris avant la publication du flag.*

## En résumé

Le challenge web Stale Cookies (idktheCTF 2026, 100 points) commence par un fichier robots.txt qui révèle /admin et /flag, et par une page /flag qui donne la recette du cookie de session : encoder le JSON en Base64, le convertir en entier, faire un XOR avec une clé, multiplier et réduire modulo un grand nombre. Le cookie décodé contient {"user": "guest", "admin": false} ; en le modifiant en admin true et en le recodant, la page /admin affiche un « Kitchen code » idk{REDACTED_this_page_is_from_the_cache}, mais la soumission répond Incorrect. Le code source montre que NaiveCache v0.1 met les pages en cache par URL et que le snapshot a été pris avant la publication du flag. Je n'ai pas pu terminer dans les temps : aucun flag valide n'a été trouvé.
