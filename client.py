import requests
import hashlib
import secrets
import time
import json


adres = 'http://127.0.0.1:8000'


def zagolovki(param, key):
    vremya = str(int(time.time() * 1000))
    nonce = secrets.token_hex(16)
    ryadok = ''
    for el in param:
        if el is not None:
            ryadok += str(el)
    ryadok += vremya + nonce + key
    token = hashlib.md5(ryadok.encode()).hexdigest()
    return {'Authorization': token, 'vremya': vremya, 'nonce': nonce}


def zapros(metod, marshrut, dann=None, key=None, param=()):
    try:
        headers = {}
        if key is not None:
            headers = zagolovki(param, key)
        otvet = requests.request(metod, adres + marshrut, json=dann,
                                 headers=headers, timeout=10)
        rez = otvet.json()
        if not otvet.ok:
            print('Ошибка', otvet.status_code, ':', rez.get('detail', rez))
            return None
        return rez
    except requests.RequestException:
        print('Не удалось получить ответ от сервера')
        return None
    except ValueError:
        print('Некорректный ответ сервера')
        return None


def pokaz(rez):
    if rez is not None:
        print(json.dumps(rez, ensure_ascii=False, indent=4))


def vvod_matr():
    bukvy = input('Введите алфавит: ')
    razmer = int(input('Введите размер квадратной матрицы: '))
    matr = []
    for n in range(razmer):
        ryadok = input(f'Строка {n + 1} (числа через пробел): ')
        stroka = []
        for el in ryadok.split():
            stroka.append(int(el))
        matr.append(stroka)
    return matr, bukvy


def registraciya():
    log = input('Логин: ')
    parol = input('Пароль: ')
    dann = {'username': log, 'password': parol}
    rez = zapros('POST', '/register', dann)
    if rez is not None:
        print(rez['message'])


def autorizaciya():
    log = input('Логин: ')
    parol = input('Пароль: ')
    dann = {'username': log, 'password': parol}
    rez = zapros('POST', '/auto', dann)
    if rez is not None:
        print(rez['message'])
        menu(rez['api_key'], rez['user_id'])


def menu(key, user_id):
    while True:
        print('\n1. информация о себе')
        print('2. изменение пароля')
        print('3. показать ключевую и обратную матрицы')
        print('4. зашифровать текст')
        print('5. расшифровать текст')
        print('6. вся история операций')
        print('7. одна запись истории')
        print('8. изменить запись истории')
        print('9. удалить запись истории')
        print('10. добавить текст')
        print('11. посмотреть текст')
        print('12. удалить текст')
        print('13. история по ID пользователя')
        print('14. очистить историю')
        print('0. выйти из системы')
        nom = input('Выберите действие: ')

        try:
            if nom == '1':
                rez = zapros('GET', '/me', key=key)
                pokaz(rez)

            elif nom == '2':
                stary_parol = input('Старый пароль: ')
                novy_parol = input('Новый пароль: ')
                dann = {'stary_parol': stary_parol, 'novy_parol': novy_parol}
                rez = zapros('PATCH', '/password', dann, key,
                             [stary_parol, novy_parol])
                pokaz(rez)

            elif nom == '3':
                matr, bukvy = vvod_matr()
                dann = {'matrica': matr, 'bukvy': bukvy}
                rez = zapros('POST', '/matrix', dann, key, [matr, bukvy])
                pokaz(rez)

            elif nom == '4':
                slovo = input('Введите текст: ')
                matr, bukvy = vvod_matr()
                dann = {'text': slovo, 'matrica': matr, 'bukvy': bukvy}
                rez = zapros('POST', '/encrypt', dann, key, [slovo, matr, bukvy])
                pokaz(rez)

            elif nom == '5':
                slovo = input('Введите зашифрованный текст: ')
                matr, bukvy = vvod_matr()
                dann = {'text': slovo, 'matrica': matr, 'bukvy': bukvy}
                rez = zapros('POST', '/decrypt', dann, key, [slovo, matr, bukvy])
                pokaz(rez)

            elif nom == '6':
                rez = zapros('GET', '/history', key=key)
                pokaz(rez)

            elif nom == '7':
                id_zapisi = int(input('ID записи: '))
                rez = zapros('GET', f'/history/{user_id}/{id_zapisi}',
                             key=key, param=[user_id, id_zapisi])
                pokaz(rez)

            elif nom == '8':
                id_zapisi = int(input('ID записи: '))
                vhod = input('Новые входные данные (Enter — не менять): ')
                vyhod = input('Новые выходные данные (Enter — не менять): ')
                dann = {'input': None, 'output': None}
                if vhod:
                    dann['input'] = vhod
                if vyhod:
                    dann['output'] = vyhod
                rez = zapros('PATCH', f'/history/{user_id}/{id_zapisi}', dann, key,
                             [user_id, id_zapisi, dann['input'], dann['output']])
                pokaz(rez)

            elif nom == '9':
                id_zapisi = int(input('ID записи: '))
                rez = zapros('DELETE', f'/history/{user_id}/{id_zapisi}',
                             key=key, param=[user_id, id_zapisi])
                pokaz(rez)

            elif nom == '10':
                slovo = input('Введите текст: ')
                dann = {'text': slovo, 'user_id': user_id}
                rez = zapros('POST', '/texts', dann, key, [slovo, user_id])
                pokaz(rez)

            elif nom == '11':
                text_id = int(input('ID текста: '))
                rez = zapros('GET', f'/texts/{text_id}?user_id={user_id}',
                             key=key, param=[text_id, user_id])
                pokaz(rez)

            elif nom == '12':
                text_id = int(input('ID текста: '))
                rez = zapros('DELETE', f'/texts/{text_id}?user_id={user_id}',
                             key=key, param=[text_id, user_id])
                pokaz(rez)

            elif nom == '13':
                rez = zapros('GET', f'/history/{user_id}',
                             key=key, param=[user_id])
                pokaz(rez)

            elif nom == '14':
                rez = zapros('DELETE', f'/history/{user_id}',
                             key=key, param=[user_id])
                pokaz(rez)

            elif nom == '0':
                rez = zapros('POST', '/logout', key=key)
                if rez is not None:
                    print(rez['message'])
                    return

            else:
                print('Нет такого действия')
        except ValueError:
            print('Необходимо ввести целое число')


def main():
    while True:
        print('\nШифр Хилла')
        print('1. регистрация')
        print('2. авторизация')
        print('0. закрыть программу')
        nom = input('Выберите действие: ')
        if nom == '1':
            registraciya()
        elif nom == '2':
            autorizaciya()
        elif nom == '0':
            break
        else:
            print('Нет такого действия')


if __name__ == '__main__':
    main()
