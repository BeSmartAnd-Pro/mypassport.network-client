# mypassport PHP client

`besmartand-pro/mypassport.network-client` — PHP 8.4+, bez zależności od Symfony ani Laravel. OAuth/PKCE obsługuje League OAuth2 Client, JWT Firebase PHP-JWT, a HTTP Guzzle.

```php
use BeSmartAndPro\MyPassport\ClientFactory;

$passport = ClientFactory::create(
    'https://mypassport.network',
    $clientId,
    $clientSecret,
    'https://sklep.example/auth/mypassport/callback',
);
$authorization = $passport->begin(['given_name', 'addresses:read']);
// Zapisz AuthorizationSession w sesji serwerowej i przekieruj na getUrl().
```

W callbacku usuń `AuthorizationSession` z sesji przed użyciem, również przy anulowaniu. Gdy jej brakuje albo callback zawiera `error`, zakończ logowanie.

```php
$result = $passport->complete($authorization, $code, $state);
// Powiąż konto po ($result->getIssuer(), $result->getSubject()).
$profile = $passport->profile($result->getToken()->getToken());
$data = $passport->graphql($result->getToken()->getToken(), '{ me { sub given_name } }');
```

`graphql()` zwraca tablicę odpowiedzi GraphQL, z polami `data` i/lub `errors`; sprawdzaj błędy także przy HTTP 200. `widget()` zwraca URL sesji edytora. `refresh()` zwraca nowy token League; zapisuj rotowany refresh token atomowo, pod blokadą.

Opcjonalny piąty argument fabryki to `GuzzleHttp\ClientInterface`. Domyślny transport nie śledzi przekierowań. Klient sprawdza state, wiek sesji, podpis ID tokenu, issuer, audience, nonce i at_hash.

Sekret, verifier i tokeny pozostają na serwerze. Nie łącz kont po niezweryfikowanym e-mailu. Skonfiguruj sesję HttpOnly, Secure i SameSite=Lax; po lokalnym logowaniu zregeneruj jej identyfikator.

Integracje frameworków są osobnymi paczkami: `besmartand-pro/mypassport.network-client-bundle` i `besmartand-pro/mypassport.network-laravel`. Obie korzystają z tej biblioteki.

Testy niezależnego klienta:

```sh
composer install
vendor/bin/phpunit --no-configuration --bootstrap vendor/autoload.php tests
```

## Język przycisku i logowania

Etykiety przycisku są dostępne w 41 językach. `SignInLabel::forLocale("en-US")` zwraca etykietę. `$client->begin(language: "en")` przekazuje do OAuth `ui_locales`. Regionalne kody są normalizowane; nieznany kod etykiety używa angielskiego. Wskazówka OAuth nie nadpisuje wyboru zapisanego przez użytkownika.

## Edytor adresu

`addresses:write` pozwala otworzyć edytor mypassport przez `POST /api/widget-sessions`. Nie umożliwia bezpośredniego zapisu adresu przez REST ani GraphQL. Użytkownik zapisuje zmiany w oknie mypassport; odczyt wyniku wymaga osobnego `addresses:read`.
