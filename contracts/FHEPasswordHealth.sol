// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/* Официальная библиотека Zama (FHEVM) */
import { FHE, ebool, euint8, externalEuint8 } from "@fhevm/solidity/lib/FHE.sol";
/* Конфиг сети (даёт адреса KMS/Coprocessor/ACL). Замени при деплое на нужный. */
import { SepoliaConfig } from "@fhevm/solidity/config/ZamaConfig.sol";

/**
 * @title FHEPasswordHealth
 * @notice Секретная оценка пароля по длине и классам символов.
 *         Вход: euint8 length, euint8 classes (битовая маска).
 *         Выход (всё зашифровано):
 *           - ok: 1=OK, 0=Improve
 *           - missingRequired: отсутствующие обязательные классы (битовая маска)
 *           - adviceMask: bit7=увеличить длину, младшие биты — пропущенные классы
 *
 *         Пароль/символы НЕ сохраняются. Контракт лишь принимает шифротексты,
 *         считает и возвращает шифротексты + события с хэндлами.
 */
contract FHEPasswordHealth is SepoliaConfig {
    /* ───────── Ownable ───────── */
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "Not owner"); _; }

    /* Биты классов (можешь использовать любые свои маски в политике):
       bit0=lowercase, bit1=UPPERCASE, bit2=digits, bit3=special */
    uint8 public constant CLASS_LOWER = 1 << 0;
    uint8 public constant CLASS_UPPER = 1 << 1;
    uint8 public constant CLASS_DIGIT = 1 << 2;
    uint8 public constant CLASS_SPEC  = 1 << 3;

    /* Флаг для adviceMask: bit7 означает "увеличить длину" */
    uint8 public constant ADVICE_INCREASE_LENGTH = 1 << 7;

    struct Policy {
        uint8 minLength;       // минимально допустимая длина
        uint8 requiredMask;    // обязательные классы (битовая маска)
        uint8 recommendedMask; // рекомендованные классы (не влияет на ok)
    }

    Policy private _policy;

    event PolicyUpdated(uint8 minLength, uint8 requiredMask, uint8 recommendedMask);

    /** Событие: результаты проверки (хэндлы) */
    event PasswordEvaluated(
        address indexed user,
        bytes32 okHandle,
        bytes32 missingRequiredHandle,
        bytes32 adviceMaskHandle
    );

    constructor() {
        owner = msg.sender;
        // Политика по умолчанию: длина >= 12, нужны lower+UPPER+digit+special
        _policy = Policy({
            minLength: 12,
            requiredMask: CLASS_LOWER | CLASS_UPPER | CLASS_DIGIT | CLASS_SPEC,
            recommendedMask: CLASS_LOWER | CLASS_UPPER | CLASS_DIGIT | CLASS_SPEC
        });
    }

    /** Обновить политику. */
    function setPolicy(uint8 minLength, uint8 requiredMask, uint8 recommendedMask) external onlyOwner {
        _policy = Policy(minLength, requiredMask, recommendedMask);
        emit PolicyUpdated(minLength, requiredMask, recommendedMask);
    }

    /** Получить текущую политику (публичные, не-FHE данные). */
    function getPolicy() external view returns (uint8 minLength, uint8 requiredMask, uint8 recommendedMask) {
        Policy memory p = _policy;
        return (p.minLength, p.requiredMask, p.recommendedMask);
    }

    /* ─────────────────────────────────────────────────────────────
       ВНУТРЕННЕЕ ядро оценки (ничего не хранит, только считает).
       Возвращает шифротексты ok/missingReq/adviceMask.
       ───────────────────────────────────────────────────────────── */
    function _evaluate(
    euint8 lengthCt,
    euint8 classesCt
) private returns (euint8 okCt, euint8 missingReqCt, euint8 adviceMaskCt)
{
    Policy memory p = _policy;

    // length OK?
    ebool lenOk = FHE.ge(lengthCt, FHE.asEuint8(p.minLength));

    // required OK?
    euint8 reqMaskCt = FHE.asEuint8(p.requiredMask);
    euint8 presentReqCt = FHE.and(classesCt, reqMaskCt);
    ebool reqOk = FHE.eq(presentReqCt, reqMaskCt);

    // ok = lenOk AND reqOk
    ebool okBool = FHE.and(lenOk, reqOk);
    okCt = FHE.select(okBool, FHE.asEuint8(1), FHE.asEuint8(0));

    // missing required
    missingReqCt = FHE.and(FHE.not(classesCt), reqMaskCt);

    // advice = bit7 (len) | missing
    euint8 lenFlagCt = FHE.select(lenOk, FHE.asEuint8(0), FHE.asEuint8(ADVICE_INCREASE_LENGTH));
    adviceMaskCt = FHE.or(missingReqCt, lenFlagCt);

    // ✅ ACL: и пользователю, и dapp-контракту
    FHE.allow(okCt, msg.sender);
    FHE.allow(missingReqCt, msg.sender);
    FHE.allow(adviceMaskCt, msg.sender);

    FHE.allowThis(okCt);
    FHE.allowThis(missingReqCt);
    FHE.allowThis(adviceMaskCt);

    emit PasswordEvaluated(
        msg.sender,
        FHE.toBytes32(okCt),
        FHE.toBytes32(missingReqCt),
        FHE.toBytes32(adviceMaskCt)
    );
}

    /* ─────────────────────────────────────────────────────────────
       ПРИВАТНАЯ проверка: только пользователь сможет читать
       (через relayer.userDecrypt с EIP-712 подписью).
       ───────────────────────────────────────────────────────────── */
    function checkPrivate(
        externalEuint8 lengthExt,
        externalEuint8 classesExt,
        bytes calldata proof
    ) external returns (euint8 okCt, euint8 missingRequiredCt, euint8 adviceMaskCt) {
        require(proof.length > 0, "Empty attestation");

        // Десериализация внешних хэндлов
        euint8 lengthCt = FHE.fromExternal(lengthExt, proof);
        euint8 classesCt = FHE.fromExternal(classesExt, proof);

        return _evaluate(lengthCt, classesCt);
    }

    /* ─────────────────────────────────────────────────────────────
       ПУБЛИЧНАЯ проверка: кроме прав пользователю, делает
       результаты публично дешифруемыми (relayer.publicDecrypt).
       ───────────────────────────────────────────────────────────── */
    function checkPublic(
        externalEuint8 lengthExt,
        externalEuint8 classesExt,
        bytes calldata proof
    ) external returns (euint8 okCt, euint8 missingRequiredCt, euint8 adviceMaskCt) {
        require(proof.length > 0, "Empty attestation");

        euint8 lengthCt = FHE.fromExternal(lengthExt, proof);
        euint8 classesCt = FHE.fromExternal(classesExt, proof);

        (okCt, missingRequiredCt, adviceMaskCt) = _evaluate(lengthCt, classesCt);

        // Публичная дешифровка для UI/мониторинга (опционально)
        FHE.makePubliclyDecryptable(okCt);
        FHE.makePubliclyDecryptable(missingRequiredCt);
        FHE.makePubliclyDecryptable(adviceMaskCt);
    }

    /* Версия для быстрой проверки, что фронт попал в нужный деплой */
    function version() external pure returns (string memory) {
        return "FHEPasswordHealth/1.0.0-sepolia";
    }
}
