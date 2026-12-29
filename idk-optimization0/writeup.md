# optimization0 — idktheCTF 2026
> Reverse engineering d'un binaire qui brouille le texte saisi : un XOR par position, puis un affichage en hexadécimal.

**Événement :** idktheCTF 2026 · **Catégorie :** reverse · **Date :** 2026-12-26

**Flag :** `idk{7H47_W45_C0mP13731y_uN0P7!M!z3d_097c3079732b0815c032eae8fb4}`

## 1. Comprendre le binaire

Le 26 décembre 2026, le groupe suit la compétition idktheCTF 2026. Le premier challenge est un exercice de reverse engineering nommé optimization0. On n'a pas le code source : on part d'un exécutable et on le lit avec un désassembleur, un outil qui retraduit le code machine en assembleur lisible. Ici, l'analyse a été faite avec Cutter / iaito sous radare2.

La compétition **idktheCTF 2026**, présentée par idktheflag, se déroule du 25 au 27 décembre 2026. Le chat du groupe suit le démarrage de l'épreuve et la liste des challenges.

![Page d'accueil d'idktheCTF 2026 avec le compte à rebours](assets/idkthectf-2026-page-evenement.jpg)
*Page d'accueil d'idktheCTF 2026 (capture du 25/12 à 08:54 UTC).*

Le challenge s'appelle **optimization0** (100 points, créé par pork_roast / Highest-Climber). Sa description est : « Reversing this is as simple as 0, 1, 2, 3! ». La page fournit deux fichiers : le binaire `optimization0` et `output.txt`. La capture indique 204 résolutions au moment où elle a été prise.

![Carte du challenge optimization0 : 100 points, énoncé et fichiers](assets/optimization0-carte-challenge.jpg)
*La carte du challenge optimization0 : 100 points, énoncé et fichiers à télécharger.*

Le **reverse engineering** (rétro-ingénierie) consiste à analyser un programme existant pour comprendre comment il fonctionne, sans disposer de ses plans ni de son code source. Pour désassembler, on peut utiliser iaito sous radare2, Ghidra, IDA Pro de Hex-Rays ou Binary Ninja. J'utilise iaito sous radare2.

![Liste des challenges idktheCTF 2026 avec leurs catégories et points](assets/idkthectf-liste-challenges.jpg)
*La liste des challenges idktheCTF 2026 au démarrage de la compétition.*

### Ouvrir le binaire dans Cutter

On ouvre le binaire `optimization0` dans Cutter. La fonction `main` est souvent la fonction principale du programme. Le programme déclare une variable `s`, fait une demande à l'utilisateur (`printf`), lit la réponse avec `fgets`, puis appelle `scramble` avant d'afficher le résultat avec `printf` et de retourner 0. Autrement dit : le texte saisi passe dans `scramble`, et c'est la sortie de `scramble` qui est affichée.

![Fenêtre Load Options de Cutter pour le binaire optimization0](assets/cutter-load-options-optimization0.jpg)
*Chargement du binaire optimization0 dans Cutter (analyse complète).*

![Désassemblage de la fonction main dans Cutter](assets/cutter-main-desassemblage.jpg)
*La fonction main dans Cutter : préparation de la pile, lecture de l'entrée et appel de scramble.*

![Extrait du main : lea rdx [var_e0h], lea rax [s], mov rsi/rdi et call sym.scramble](assets/main-appel-scramble.jpg)
*Le passage des deux arguments à scramble : le tampon d'entrée s et le tampon de sortie var_e0h.*

![Extrait du main : appel à printf après scramble](assets/main-printf-resultat.jpg)
*Après le call, le main affiche la sortie de scramble.*

![Fin du main : mov eax, 0 ; leave ; ret](assets/main-return-0.jpg)
*La fin de main : return 0.*

### Les symboles et les arguments de scramble

Les noms lisibles par l'humain (`main`, `sym.scramble`, `fgets`, `printf`, `sprintf`...) sont des **symboles** : ils sont associés à une adresse mémoire dans le binaire et sauvent du temps pour repérer les fonctions.

`scramble` reçoit deux arguments : un pointeur vers du texte (`char *arg1`, le tampon `s`) et un second argument (`int64_t arg2`, le tampon de sortie `var_e0h`). `[s]` est le tampon d'entrée ; `var_e0h` est une deuxième zone vide réservée sur la pile, à l'offset -0xe0 par rapport à RBP.

![Liste des symboles de Cutter : main, sym.scramble, fgets, printf, sprintf](assets/cutter-liste-symboles.jpg)
*La liste des symboles : main, sym.scramble, fgets, printf, sprintf et les autres.*

## 2. Lire la fonction scramble

scramble reçoit deux adresses en paramètres : celle du texte d'entrée (s) et celle d'un tampon de sortie (var_e0h). Son code tient en une boucle de 64 tours.

L'en-tête de la fonction dans Cutter indique `scramble(char *arg1, int64_t arg2)`. Le désassembleur lui a donné le nom `scramble` (brouiller) ; son corps commence par sauvegarder les deux pointeurs reçus sur la pile.

![En-tête de la fonction scramble dans Cutter](assets/scramble-signature-fonction.jpg)
*L'en-tête de scramble dans Cutter : deux arguments, un pointeur vers le texte et un second pointeur.*

La fonction sauvegarde le pointeur d'entrée dans `var_18h` et le pointeur de sortie dans `var_20h`, initialise un compteur `i` à 0, puis saute à la vérification de boucle. À chaque tour (0x1228–0x1278), tant que `i` est inférieur ou égal à 63 (0x3F), le processeur lit le i-ème caractère du texte d'entrée, le mélange avec le compteur `i`, écrit le résultat en hexadécimal dans le tampon de sortie, puis ajoute 1 à `i`.

![Désassemblage complet de la fonction scramble dans Cutter](assets/scramble-desassemblage-complet.jpg)
*Le désassemblage complet de scramble dans Cutter.*

### La boucle et ses sauts

Le compteur `i` est stocké dans `var_4h` : `mov dword [var_4h], 0` puis `jmp 0x1274`. Le saut conditionnel `jle` (jump if less or equal) remonte vers 0x1228 : c'est la signature classique d'une boucle `for (int i = 0; ...)`.

Quand on suit les flèches du graphe de contrôle, on voit la comparaison de `i` avec 0x3F (63 en hexadécimal), le corps de la boucle, puis le retour vers le début tant que la condition est vraie.

![Initialisation du compteur var_4h à 0 et saut vers 0x1274](assets/scramble-initialisation-boucle.jpg)
*Initialisation du compteur de boucle : var_4h = 0 puis saut vers la vérification.*

![Graphe de contrôle de scramble dans Cutter](assets/scramble-graphe-controle.jpg)
*Le graphe de contrôle de la boucle de scramble.*

![Graphe montrant le saut conditionnel jle vers 0x1228](assets/scramble-boucle-jle.jpg)
*Le saut conditionnel jle qui remonte au début de la boucle (0x1228).*

![Corps de la boucle de scramble dans Cutter](assets/scramble-corps-boucle.jpg)
*Le corps de la boucle : lecture de l'octet, XOR avec i, calcul de l'adresse 2*i et appel à sprintf.*

### Le compteur, le pointeur et la lecture d'un octet

`var_4h` est le compteur de boucle : il prend 0, puis sa valeur est mise dans `eax` et convertie en 64 bits avec `movsxd rdx, eax`. En parallèle, `var_18h` contient le pointeur vers le texte d'entrée : sa valeur est mise dans `rax`, puis `add rax, rdx` calcule l'adresse du i-ème caractère (`arg1 + i`).

Ensuite, `movzx eax, byte [rax]` lit un seul octet en mémoire et le copie dans `eax` en remplissant le reste avec des zéros. Cet octet est rangé dans `var_5h`. `al` est le premier octet (les 8 bits de droite) du registre `RAX`.

![Extrait montrant le compteur var_4h utilisé dans la boucle](assets/scramble-compteur-var4h.jpg)
*Le compteur de boucle var_4h.*

![Extrait montrant var_18h et le calcul de l'adresse avec add rax, rdx](assets/scramble-pointeur-var18h.jpg)
*Le pointeur var_18h et le calcul de l'adresse du i-ème caractère.*

![Extrait montrant movzx eax, byte [rax] puis le stockage dans var_5h](assets/scramble-lecture-octet-movzx.jpg)
*Lecture de l'octet avec movzx eax, byte [rax], puis stockage dans var_5h.*

### XOR et conversion hexadécimale

Le processeur mélange le caractère dans `var_5h` avec le compteur `i` par un **XOR** (ou exclusif) : le résultat vaut 1 quand les deux bits comparés sont différents, et 0 sinon. Comme chaque position `i` a sa propre valeur de mélange, deux lettres identiques placées à des endroits différents ne donnent pas le même résultat.

Le programme calcule ensuite l'adresse d'écriture dans le tampon de sortie à la position `2 * i`, puis appelle `sprintf` avec le format `%02x` : chaque octet mélangé devient exactement deux caractères hexadécimaux (par exemple 0x65 devient « 65 »). La sortie est donc deux fois plus longue que l'entrée (2 × 64 caractères au maximum).

> La fonction scramble prend ton texte lettre par lettre (les 64 premières), transforme chaque lettre en faisant un XOR avec sa position (0, 1, 2...), puis écrit le résultat sous forme de 2 chiffres hexadécimaux dans le tampon de sortie grâce à sprintf.

![Schéma des registres et de RAX](assets/schema-registres-rax.jpg)
*Le schéma des registres : RAX et ses sous-parties, dont al (les 8 bits de droite).*

![Rappel de la carte du challenge optimization0 avec l'indice 0, 1, 2, 3](assets/optimization0-carte-rappel.jpg)
*Rappel de l'indice du challenge (« 0, 1, 2, 3! ») pendant l'explication de la boucle.*

![Extrait de scramble montrant le calcul de 2*i, sprintf et l'incrément de i](assets/scramble-sprintf-boucle.jpg)
*Le calcul de l'adresse 2*i, l'appel à sprintf avec « %02x » et l'incrément du compteur.*

## 3. Inverser le mélange et retrouver le flag

Le XOR a une propriété pratique : il s'annule lui-même. (A ^ i) ^ i = A. On peut donc défaire exactement la transformation sans rien deviner.

La chaîne hexadécimale produite par le programme contient chaque octet mélangé sous forme de deux caractères. On la découpe en paires, on convertit chaque paire en octet, on refait `octet ^ position`, puis on transforme le résultat en caractère. Le script Python ci-dessous fait ce travail sur la chaîne du challenge.

```python
hex_data = "69656978334d3230575e3e3e534e3e624020212427246f486d572a4b2b3c533e5a12467c141c11441b191d121b1e1c4d00090306570505055d585f035a5f0a42"

# 1. Découpe par paquets de 2 caractères et convertit en octets
octets = bytes.fromhex(hex_data)

# 2. Inverse le XOR (octet ^ position) et transforme chaque résultat en caractère
flag = ""
for i in range(len(octets)):
    flag += chr(octets[i] ^ i)

print(flag)
```
*Le script d'inversion complet, exécuté sur la chaîne hexadécimale du challenge.*

### Le flag

En exécutant ce script, on obtient le flag :

`idk{7H47_W45_C0mP13731y_uN0P7!M!z3d_097c3079732b0815c032eae8fb4}`

Le début se lit en leetspeak : `7H47_W45_C0mP13731y_uN0P7!M!z3d` donne « THAT WAS COMPLETELY UNOPTIMIZED ». La soumission est validée : le challenge rapporte 100 points.

![Carte du challenge optimization0 montrant le message Correct](assets/optimization0-valide-correct.jpg)
*Capture de la validation : optimization0 est marqué « Correct » (100 points).*

### Après la validation : graphe, pseudocode et XOR

Après coup, le chat revient sur l'analyse avec d'autres vues : le graphe de la fonction `scramble` dans Cutter, puis le pseudocode décompileur de Ghidra (le chat note qu'avec Ghidra, ça aurait été plus direct). Plus tard, une question du groupe sur l'opérateur `^` donne lieu à une capture de la définition du XOR sur Wikipédia.

![Vue graphe de la fonction scramble dans Cutter](assets/scramble-graphe-cutter.jpg)
*En graphe, la fonction scramble donne ceci (Cutter).*

![Pseudocode de la fonction dans Ghidra](assets/ghidra-pseudocode-main.jpg)
*Le pseudocode de Ghidra : la fonction est très lisible grâce au décompileur.*

![Capture téléphone de la page Wikipédia sur le OU exclusif (XOR)](assets/xor-wikipedia.jpg)
*Définition du XOR consultée sur Wikipédia pendant les questions du groupe.*

## En résumé

Le challenge optimization0 (idktheCTF 2026) demande de comprendre un binaire sans code source. Sa fonction main lit le texte saisi par l'utilisateur et le passe à une fonction scramble, qui parcourt les 64 premiers caractères : elle mélange chaque octet avec sa position par un XOR, puis convertit le résultat en deux caractères hexadécimaux avec sprintf. Comme un XOR est réversible, il suffit de refaire la même opération dans l'autre sens sur la chaîne hexadécimale fournie pour retrouver chaque lettre. Le script Python de résolution donne le flag idk{7H47_W45_C0mP13731y_uN0P7!M!z3d_097c3079732b0815c032eae8fb4}, et la soumission est validée avec 100 points.
