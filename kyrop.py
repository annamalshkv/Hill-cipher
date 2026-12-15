from typing import Optional
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel
from datetime import datetime
from threading import Lock
import hashlib
import secrets
import json
import os
import uvicorn

app = FastAPI(title='шифр хилла')

texts = {}
next_id = 1
put = os.path.dirname(os.path.abspath(__file__))


class Hran:
    def __init__(self, imya):
        self.imya = os.path.join(put, imya)

    def zagruz(self):
        if not os.path.exists(self.imya):
            return []
        with open(self.imya, 'r', encoding='utf-8') as fail:
            soderzh = fail.read().strip()
            if soderzh:
                return json.loads(soderzh)
            return []

    def sohran(self, dann):
        with open(self.imya, 'w', encoding='utf-8') as fail:
            json.dump(dann, fail, ensure_ascii=False, indent=4)

    def nov_id(self, dann):
        if not dann:
            return 1
        nom = dann[0]['id']
        for zap in dann:
            if zap['id'] > nom:
                nom = zap['id']
        return nom + 1


polz_hran = Hran('kyrop_users.json')
istor_hran = Hran('kyrop_history.json')


class Podpis:
    srok = 5

    def __init__(self, hran):
        self.hran = hran
        self.ispolz = {}
        self.zamok = Lock()

    def sozdat(self, param, vremya, key, nonce):
        ryadok = ''
        for el in param:
            if el is not None:
                ryadok += str(el)
        ryadok += str(vremya) + nonce + key
        return hashlib.md5(ryadok.encode()).hexdigest()

    def prover(self, token, vremya, param, nonce):
        try:
            moment = int(vremya) / 1000
        except (TypeError, ValueError, OverflowError):
            raise HTTPException(status_code=401, detail='подпись не действительна')
        with self.zamok:
            seychas = datetime.now().timestamp()
            nov_ispolz = {}
            for el in self.ispolz:
                srok = self.ispolz[el]
                if srok >= seychas:
                    nov_ispolz[el] = srok
            self.ispolz = nov_ispolz
            if nonce and abs(seychas - moment) <= self.srok * 60:
                for polz in self.hran.zagruz():
                    if polz['api_key'] is not None:
                        podpis_polz = self.sozdat(param, vremya, polz['api_key'], nonce)
                        if secrets.compare_digest(podpis_polz, token):
                            if token in self.ispolz:
                                raise HTTPException(status_code=401, detail='повторный запрос')
                            self.ispolz[token] = moment + self.srok * 60
                            return polz
        raise HTTPException(status_code=401, detail='подпись не действительна')


podpis = Podpis(polz_hran)


class ShifrHilla:
    def __init__(self, alf, matr):
        if len(alf) < 2 or len(set(alf)) != len(alf):
            raise HTTPException(status_code=400, detail='в алфавите должно быть не менее двух разных символов без повторений')
        self.razmer = len(matr)
        if not self.razmer:
            raise HTTPException(status_code=400, detail='матрица должна быть квадратной')
        for ryadok in matr:
            if len(ryadok) != self.razmer:
                raise HTTPException(status_code=400, detail='матрица должна быть квадратной')
        self.alf = alf
        self.matr = matr
        self.mod = len(alf)
        opred = self.opredel(matr)
        try:
            obr_opred = pow(opred, -1, self.mod)
        except ValueError:
            raise HTTPException(status_code=400, detail='матрица не имеет обратной по модулю алфавита')
        self.obr_matr = []
        for n in range(self.razmer):
            ryadok = []
            for m in range(self.razmer):
                znak = (-1) ** (n + m)
                znach = self.opredel(self.minor(matr, m, n))
                znach = (znak * znach * obr_opred) % self.mod
                ryadok.append(znach)
            self.obr_matr.append(ryadok)

    def minor(self, matr, n, m):
        rez = []
        for k in range(len(matr)):
            if k != n:
                ryadok = matr[k][:m] + matr[k][m + 1:]
                rez.append(ryadok)
        return rez

    def opredel(self, matr):
        if not matr:
            return 1
        if len(matr) == 1:
            return matr[0][0]
        rez = 0
        for n in range(len(matr[0])):
            el = matr[0][n]
            if el != 0:
                znak = (-1) ** n
                rez += znak * el * self.opredel(self.minor(matr, 0, n))
        return rez

    def preobr(self, slovo, matr):
        if len(slovo) % self.razmer:
            raise HTTPException(status_code=400, detail='длина текста должна быть кратна размеру матрицы')
        for simv in slovo:
            if simv not in self.alf:
                raise HTTPException(status_code=400, detail=f"символа '{simv}' нет в алфавите")
        rez = []
        for n in range(0, len(slovo), self.razmer):
            blok = []
            for simv in slovo[n:n + self.razmer]:
                blok.append(self.alf.index(simv))
            for ryadok in matr:
                nom = 0
                for m in range(len(blok)):
                    el = ryadok[m]
                    x = blok[m]
                    nom += el * x
                nom = nom % self.mod
                rez.append(self.alf[nom])
        return ''.join(rez)

    def shifr(self, slovo):
        return self.preobr(slovo, self.matr)

    def rasshifr(self, slovo):
        return self.preobr(slovo, self.obr_matr)


class regist(BaseModel):
    username: str
    password: str


class avtoriz(BaseModel):
    username: str
    password: str


class parol(BaseModel):
    stary_parol: str
    novy_parol: str


class TextCreate(BaseModel):
    text: str
    user_id: Optional[int] = None


class zapros_matr(BaseModel):
    matrica: list[list[int]]
    bukvy: str


class zapros_shifr(BaseModel):
    text: str
    matrica: list[list[int]]
    bukvy: str


class zapros_rasshifr(BaseModel):
    text: str
    matrica: list[list[int]]
    bukvy: str


class obnov_istor(BaseModel):
    input: Optional[str] = None
    output: Optional[str] = None


def hash_parol(par):
    return hashlib.sha256(par.encode()).hexdigest()


def prover_id(polz, user_id):
    if user_id is not None and polz['id'] != user_id:
        raise HTTPException(status_code=403, detail='нет доступа')


def save_history(user_id: int, action: str, text_id: Optional[int] = None,
                 vhod=None, vyhod=None):
    "запись действия в историю"
    istor = istor_hran.zagruz()
    istor.append({'id': istor_hran.nov_id(istor), 'user_id': user_id,
                  'action': action, 'text_id': text_id, 'input': vhod,
                  'output': vyhod, 'vremya': datetime.now().isoformat()})
    istor_hran.sohran(istor)


@app.post('/register')
def registraciya(dann: regist):
    polzovat = polz_hran.zagruz()
    if not dann.username.strip() or not dann.password.strip():
        raise HTTPException(status_code=400, detail='введите логин и пароль')
    for polz in polzovat:
        if polz['username'] == dann.username:
            raise HTTPException(status_code=400, detail='пользователь существует')
    nom = polz_hran.nov_id(polzovat)
    kluch = secrets.token_hex(16)
    polzovat.append({'id': nom, 'username': dann.username,
                     'password_hash': hash_parol(dann.password), 'api_key': kluch})
    polz_hran.sohran(polzovat)
    return {'status': 200, 'message': 'регистрация прошла успешно',
            'user_id': nom, 'api_key': kluch}


@app.post('/auto')
def autorizaciya(dann: avtoriz):
    polzovat = polz_hran.zagruz()
    for polz in polzovat:
        if polz['username'] == dann.username:
            if not secrets.compare_digest(polz['password_hash'], hash_parol(dann.password)):
                raise HTTPException(status_code=401, detail='неверный пароль')
            kluch = secrets.token_hex(16)
            polz['api_key'] = kluch
            polz_hran.sohran(polzovat)
            return {'status': 200, 'message': 'успешная авторизация',
                    'user_id': polz['id'], 'api_key': kluch}
    raise HTTPException(status_code=404, detail='пользователя нет')


@app.patch('/password')
def smena_parol(dann: parol, token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    polz = podpis.prover(token, vremya, [dann.stary_parol, dann.novy_parol], nonce)
    if not secrets.compare_digest(polz['password_hash'], hash_parol(dann.stary_parol)):
        raise HTTPException(status_code=401, detail='неверный старый пароль')
    if not dann.novy_parol.strip():
        raise HTTPException(status_code=400, detail='новый пароль не может быть пустым')
    polzovat = polz_hran.zagruz()
    for el in polzovat:
        if el['id'] == polz['id']:
            el['password_hash'] = hash_parol(dann.novy_parol)
            break
    polz_hran.sohran(polzovat)
    return {'status': 200, 'message': 'пароль изменен'}


@app.get('/me')
def moi_dann(token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    polz = podpis.prover(token, vremya, [], nonce)
    return {'status': 200, 'id': polz['id'], 'username': polz['username']}


@app.post('/matrix')
def poluch_matr(dann: zapros_matr, token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    podpis.prover(token, vremya, [dann.matrica, dann.bukvy], nonce)
    hill = ShifrHilla(dann.bukvy, dann.matrica)
    return {'status': 200, 'matrica': hill.matr, 'obr_matrica': hill.obr_matr,
            'size': f'{hill.razmer}x{hill.razmer}', 'alphabet': dann.bukvy, 'mod': hill.mod}


@app.post('/encrypt')
def zashifr(dann: zapros_shifr, token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    polz = podpis.prover(token, vremya, [dann.text, dann.matrica, dann.bukvy], nonce)
    if not dann.text:
        raise HTTPException(status_code=400, detail='текст не должен быть пустым')
    hill = ShifrHilla(dann.bukvy, dann.matrica)
    rez = hill.shifr(dann.text)
    save_history(polz['id'], 'шифрование', vhod=dann.text, vyhod=rez)
    return {'status': 200, 'zashifrovannyj_tekst': rez, 'matrica': hill.matr}


@app.post('/decrypt')
def rasshifr(dann: zapros_rasshifr, token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    polz = podpis.prover(token, vremya, [dann.text, dann.matrica, dann.bukvy], nonce)
    if not dann.text:
        raise HTTPException(status_code=400, detail='текст не должен быть пустым')
    hill = ShifrHilla(dann.bukvy, dann.matrica)
    rez = hill.rasshifr(dann.text)
    save_history(polz['id'], 'расшифрование', vhod=dann.text, vyhod=rez)
    return {'status': 200, 'rasshifrovannyj_tekst': rez}


@app.post('/texts', status_code=201)
def create_text(data: TextCreate, token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    "добавить текст"
    polz = podpis.prover(token, vremya, [data.text, data.user_id], nonce)
    prover_id(polz, data.user_id)
    if not data.text.strip():
        raise HTTPException(status_code=400, detail='текст не должен быть пустым')
    global next_id
    text = {'id': next_id, 'text': data.text, 'user_id': polz['id']}
    texts[next_id] = text
    next_id += 1
    save_history(polz['id'], 'добавление текста', text['id'], vhod=data.text)
    return text


@app.delete('/texts/{text_id}')
def delete_text(text_id: int, user_id: Optional[int] = None,
                token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    "удалить текст по номеру"
    polz = podpis.prover(token, vremya, [text_id, user_id], nonce)
    prover_id(polz, user_id)
    if text_id not in texts or texts[text_id]['user_id'] != polz['id']:
        raise HTTPException(status_code=404, detail='текст не найден')
    del texts[text_id]
    save_history(polz['id'], 'Удаление текста', text_id)
    return {'detail': 'Текст удалён'}


@app.get('/texts/{text_id}')
def get_text(text_id: int, user_id: Optional[int] = None,
             token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    "получить текст по номеру"
    polz = podpis.prover(token, vremya, [text_id, user_id], nonce)
    prover_id(polz, user_id)
    if text_id not in texts or texts[text_id]['user_id'] != polz['id']:
        raise HTTPException(status_code=404, detail='текст не найден')
    save_history(polz['id'], 'просмотр текста', text_id)
    return texts[text_id]


@app.get('/history')
def vsya_istor(token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    polz = podpis.prover(token, vremya, [], nonce)
    istor = []
    for zap in istor_hran.zagruz():
        if zap['user_id'] == polz['id']:
            istor.append(zap)
    return {'status': 200, 'history': istor, 'total': len(istor)}


@app.get('/history/{user_id}')
def get_history(user_id: int, token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    "получить историю"
    polz = podpis.prover(token, vremya, [user_id], nonce)
    prover_id(polz, user_id)
    istor = []
    for zap in istor_hran.zagruz():
        if zap['user_id'] == user_id:
            istor.append(zap)
    return istor


@app.delete('/history/{user_id}')
def delete_history(user_id: int, token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    "удалить историю"
    polz = podpis.prover(token, vremya, [user_id], nonce)
    prover_id(polz, user_id)
    istor = []
    for zap in istor_hran.zagruz():
        if zap['user_id'] != user_id:
            istor.append(zap)
    istor_hran.sohran(istor)
    return {'detail': 'история удалена'}


@app.get('/history/{user_id}/{id_zapisi}')
def poluch_zap(user_id: int, id_zapisi: int, token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    polz = podpis.prover(token, vremya, [user_id, id_zapisi], nonce)
    prover_id(polz, user_id)
    for zap in istor_hran.zagruz():
        if zap['id'] == id_zapisi and zap['user_id'] == user_id:
            return {'status': 200, 'zapis': zap}
    raise HTTPException(status_code=404, detail='нет такой записи')


@app.patch('/history/{user_id}/{id_zapisi}')
def obnov_zap(user_id: int, id_zapisi: int, dann: obnov_istor,
              token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    polz = podpis.prover(token, vremya, [user_id, id_zapisi, dann.input, dann.output], nonce)
    prover_id(polz, user_id)
    if dann.input is None and dann.output is None:
        raise HTTPException(status_code=400, detail='нечего обновлять')
    istor = istor_hran.zagruz()
    for zap in istor:
        if zap['id'] == id_zapisi and zap['user_id'] == user_id:
            if dann.input is not None:
                zap['input'] = dann.input
            if dann.output is not None:
                zap['output'] = dann.output
            istor_hran.sohran(istor)
            return {'status': 200, 'message': 'запись обновлена', 'zapis': zap}
    raise HTTPException(status_code=404, detail='нет такой записи')


@app.delete('/history/{user_id}/{id_zapisi}')
def udalit_zap(user_id: int, id_zapisi: int, token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    polz = podpis.prover(token, vremya, [user_id, id_zapisi], nonce)
    prover_id(polz, user_id)
    istor = istor_hran.zagruz()
    nov_istor = []
    for zap in istor:
        if not (zap['id'] == id_zapisi and zap['user_id'] == user_id):
            nov_istor.append(zap)
    if len(nov_istor) == len(istor):
        raise HTTPException(status_code=404, detail='нет такой записи')
    istor_hran.sohran(nov_istor)
    return {'status': 200, 'message': 'запись удалена'}


@app.post('/logout')
def vyhod(token: str = Header(..., alias='Authorization'), vremya: str = Header(...), nonce: str = Header(...)):
    polz = podpis.prover(token, vremya, [], nonce)
    polzovat = polz_hran.zagruz()
    for el in polzovat:
        if el['id'] == polz['id']:
            el['api_key'] = None
            break
    polz_hran.sohran(polzovat)
    return {'status': 200, 'message': 'выход выполнен'}


if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=8000)
