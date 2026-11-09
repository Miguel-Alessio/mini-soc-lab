# Tunul energetic al lui Doctor Doom – Charge-Up & Fire

Sistem de control pentru repulsorul lui Doom, realizat pe **Arduino Uno R3** în Wokwi.

## Cum se declanșează secvența
Secvența pornește la **apăsarea butonului verde START** (pinul 2).
Butonul este conectat între pinul 2 și GND, iar pinul e setat `INPUT_PULLUP`, deci în repaus citește `HIGH`, iar apăsat citește `LOW`.
Codul detectează doar momentul apăsării (frontul HIGH → LOW) și are debounce de 50 ms, ca să nu pornească secvența de mai multe ori dintr-o singură apăsare.

## Funcționare
1. **Așteptare** – toate LED-urile sunt stinse, sistemul așteaptă butonul.
2. **Charge-Up** – LED-ul albastru (nucleul de încărcare) se aprinde **gradual de la 0% la 100%** în 3 secunde.
   Intensitatea se calculează din timpul scurs cu `millis()` și se aplică prin PWM cu `analogWrite()` (valori 0–255).
3. **Fire** – în momentul în care nucleul ajunge la intensitate maximă (255), **cele două LED-uri roșii se aprind simultan**: energia este eliberată.
4. După 1,5 secunde sistemul se descarcă (toate LED-urile se sting) și poate fi pornit din nou.

Programul e scris ca o **mașină de stări** (`ASTEPTARE → INCARCARE → FIRE`) și este complet **non-blocant**: nu folosește `delay()`, deci butonul și restul logicii rămân active tot timpul.

## Componente și rolul lor
| Componentă | Pin | Rol |
|---|---|---|
| Arduino Uno R3 | – | Controlerul sistemului |
| Buton START | 2 | Declanșează secvența (INPUT_PULLUP) |
| LED albastru „Nucleu” + rezistor 220 Ω | 9 (PWM) | Nucleul de încărcare, aprindere graduală |
| LED roșu „Fire 1” + rezistor 220 Ω | 12 | Repulsor 1, se aprinde la Fire |
| LED roșu „Fire 2” + rezistor 220 Ω | 13 | Repulsor 2, se aprinde simultan cu Fire 1 |
| Buzzer | 8 | Efect sonor (upgrade) |

Rezistoarele de 220 Ω limitează curentul prin LED-uri ca să nu se ardă nici LED-urile, nici pinii plăcii.
Nucleul e pe pinul 9 pentru că acesta suportă PWM și folosește Timer1, care nu intră în conflict cu funcția `tone()` a buzzerului (aceasta folosește Timer2).

## Upgrade-uri
- **Efect sonor**: în timpul încărcării, tonul buzzerului crește odată cu energia acumulată, iar la Fire sună un ton ascuțit.
- **Mesaje pe Serial Monitor** pentru fiecare etapă (Charge-Up, Fire, descărcare).
- **Cod non-blocant** cu `millis()` și debounce pentru buton.
- **Secvență repetabilă**: după tragere sistemul revine automat în starea de așteptare.
