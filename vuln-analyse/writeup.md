# Analyse du binaire vuln — idktheCTF 2026
> Analyse statique d'un binaire ELF (main, setjmp, gets, strncmp, stack canary) commencée le 26/12 et arrêtée avant la fin, faute de temps.

**Événement :** idktheCTF 2026 · **Catégorie :** pwn · **Date :** 2026-12-27

## 1. Découverte du binaire

Après le challenge web, le groupe ouvre un second binaire pendant la compétition. Le chat ne donne pas le nom du challenge ; le fichier analysé s'appelle simplement vuln.

Le binaire est un exécutable Linux en 64 bits, de type **ELF** (Executable and Linkable Format), **stripped** : ses symboles ont été retirés, ce qui oblige à lire les fonctions à leur adresse. Il est lié dynamiquement à la bibliothèque standard C (`libc.so.6`).

Les deux commandes du terminal, `file ./vuln` et `ldd ./vuln`, servent à voir ces détails et les librairies utilisées.

![Sortie de file ./vuln : ELF 64-bit LSB executable, x86-64, dynamically linked, stripped](assets/vuln-file-elf.jpg)
*file ./vuln : ELF 64-bit LSB executable, x86-64, lié dynamiquement, stripped.*

![Sortie de ldd ./vuln : libc.so.6 et ld-linux-x86-64.so.2](assets/vuln-ldd-libc.jpg)
*ldd ./vuln : le binaire dépend de libc.so.6 et du chargeur ld-linux-x86-64.so.2.*

Le groupe retrouve le `main` dans Ghidra et en affiche le code décompilé. Le pseudocode montre toute la logique du programme : initialisation, lecture d'un rapport, question « Do you want to play a game? », comparaisons de chaînes, boucle avec un tableau global, pointeur de fonction et vérification finale du stack canary.

![Décompilation Ghidra du main de vuln](assets/vuln-ghidra-main.jpg)
*Le main décompilé dans Ghidra.*

![Décompilation Ghidra des fonctions appelées par le main](assets/vuln-ghidra-fonctions.jpg)
*Les autres fonctions décompilées dans Ghidra.*

## 2. Initialisation et protections

Le début du main installe un environnement particulier : pas de tampon de sortie, un gestionnaire pour le signal SIGSEGV, un point de reprise setjmp, et un stack canary.

La pile est préparée classiquement : `push rbp` sauvegarde l'ancien frame pointer, `mov rbp, rsp` crée le nouveau, et `sub rsp, 0x20` réserve 32 octets sur la pile.

`mov rax, qword fs:[0x28]` puis `mov qword [rbp-0x8], rax` récupèrent une valeur de sécurité appelée **stack canary** et la stockent dans la stack frame. Elle sert à détecter une corruption de la pile avant le retour de la fonction.

![Début du désassemblage du main : setvbuf, signal, setjmp](assets/vuln-main-desassemblage-debut.jpg)
*Le début du main : désactivation du buffering, appel à signal puis setjmp.*

Le programme désactive d'abord le buffering de `stdout` avec `setvbuf` : les affichages partent immédiatement, sans attendre que le tampon se remplisse.

Il installe ensuite un gestionnaire de signal : `mov edi, 0xb` (11 en décimal, soit **SIGSEGV**, le segmentation fault) et `lea rax, [0x404012c5]` passent l'adresse du gestionnaire à `__sysv_signal`.

Enfin, `setjmp(data.00404120)` sauvegarde un contexte d'exécution : au premier passage il retourne 0 ; après un `longjmp`, il retourne une valeur non nulle. Le test `test eax, eax` suivi de `jnz 0x4017e8` branche donc vers un chemin de reprise.

![Code décompilé Ghidra du main, session 5](assets/vuln-ghidra-main-session5.jpg)
*Le main décompilé dans Ghidra (session 5) : on retrouve setvbuf, signal, setjmp et les appels suivants.*

## 3. Lecture du rapport avec gets

La première action visible est un appel à une fonction à 0x4012fd, suivi d'une demande de rapport écrite dans un buffer global avec gets.

Le programme appelle `fcn.004012fd`, puis affiche `printf("Write a quick report about the state of the program:")` et lit la réponse avec `gets()` dans le buffer global à l'adresse `0x004040e0`.

En Pwn, `gets()` est une fonction à surveiller : elle ne vérifie jamais la taille des données saisies. Elle lit l'entrée jusqu'à un retour à la ligne ou la fin du flux, sans limite par rapport à la capacité du buffer. Si l'utilisateur fournit plus de données que le buffer ne peut en contenir, les octets supplémentaires écrasent les données adjacentes en mémoire (variables locales, pointeur de base ou adresse de retour). C'est pour cette raison que `gets()` a été retirée de la bibliothèque standard C à partir de C11.

Juste après, le programme charge l'adresse `0x00401371` dans la variable globale `[0x004041f8]`.

![Suite du main décompilé dans Ghidra](assets/vuln-ghidra-main-suite.jpg)
*La suite du main décompilé : printf, gets dans le buffer global, puis chargement de l'adresse 0x401371 dans [0x4041f8].*

Le programme pose ensuite la question `Do you want to play a game?` et lit la réponse avec `fgets(rbp-0x10, 8, stdin)` : contrairement à `gets()`, `fgets()` limite la lecture à 8 octets. Si `fgets()` retourne NULL, le programme saute à `0x4017bc`.

Trois comparaisons `strncmp()` suivent : 3 caractères avec la chaîne à `0x40227e`, 2 caractères avec la chaîne à `0x402282`, puis 3 caractères avec la chaîne à `0x402297`. Selon la réponse, le programme appelle `fcn.0040141a`, affiche `No game, no flag`, ou incrémente un compteur et remplit un tableau global à `0x40401f0` (`array[counter] = 1`). La boucle recommence tant que le compteur est inférieur ou égal à 2 ; après trois réponses correspondantes, elle affiche `Clearly_you_cant_make_up_your_mind._Lets_just_continue_in_that_case.`. Une réponse non reconnue affiche `I don't understand.` et repose la question.

![Désassemblage du main autour des comparaisons et du pointeur de fonction](assets/vuln-desassemblage-4017c2.jpg)
*Le désassemblage autour des comparaisons, du tableau global et du pointeur de fonction.*

## 4. Pointeur de fonction, canary et conclusion

La fin du main enchaîne un appel indirect, un message de succès et la vérification du stack canary.

Le programme récupère le pointeur global `[0x4041f8]`, vérifie qu'il n'est pas nul, puis appelle la fonction à cette adresse : `call rax`. Le chat note qu'il s'agit d'un **indirect function call** (appel indirect), une construction vue pour la première fois.

Il affiche ensuite `Recovery has been successful`, puis revérifie le stack canary : `mov rdx, [rbp-0x8]`, `sub rdx, qword fs:[0x28]`, `jz 0x401810`, sinon `call __stack_chk_fail`. La fonction se termine par `leave` et `ret`.

Le diagramme construit à partir des notes résume tout le flot du main. Il rappelle que les adresses, chaînes et fonctions non encore résolues restent à analyser, en particulier le corps du gestionnaire SIGSEGV. **Je n'ai pas pu terminer dans les temps** : les fonctions `fcn.004012fd` et `fcn.0040141a` n'ont pas été étudiées et aucun flag n'a été trouvé.

![Diagramme du flot du main de vuln](assets/analyse_main_pwn_diagramme.png)
*Diagramme du main construit à partir des notes (SVG exporté en PNG).*

![Version du diagramme envoyée dans le chat WhatsApp](assets/vuln-diagramme-main-chat.jpg)
*La version du diagramme envoyée dans le chat WhatsApp le 27/12 à 20:59.*

## En résumé

Ce second binaire, vuln, est un ELF 64 bits stripped lié à libc. Son main désactive le buffering de stdout, installe un gestionnaire SIGSEGV à 0x404012c5, sauvegarde un contexte avec setjmp, place un stack canary sur la pile, puis lit un rapport avec gets dans un buffer global (0x4040e0) — une lecture sans limite qui évoque un buffer overflow. Il pose ensuite la question « Do you want to play a game? », compare la réponse avec trois chaînes via strncmp, gère un compteur et un tableau global, puis appelle un pointeur de fonction global avant d'afficher « Recovery has been successful » et de revérifier le canary. L'analyse s'arrête avant l'étude des fonctions fcn.004012fd et fcn.0040141a et aucun flag n'a été trouvé : je n'ai pas pu terminer dans les temps.
