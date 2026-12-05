// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

#include "seal/util/polyarithsmallmod.h"
#include "seal/util/uintarith.h"
#include "seal/util/uintcore.h"

#ifdef SEAL_USE_INTEL_HEXL
#include "hexl/hexl.hpp"
#endif
#if defined(SEAL_USE_INTRIN) && defined(__aarch64__) && defined(__ARM_NEON) && !defined(_MSC_VER)
#define SEAL_POLY_ARITH_USE_SIMD
#include <arm_neon.h>
#elif defined(SEAL_USE_INTRIN) && (defined(__x86_64__) || defined(_M_X64))
#define SEAL_POLY_ARITH_USE_SIMD
#include <immintrin.h>
#elif defined(SEAL_USE_WASM_KERNELS)
#define SEAL_POLY_ARITH_USE_SIMD
#include <array>
#include <wasm_simd128.h>
#endif

using namespace std;

namespace seal
{
    namespace util
    {
        namespace
        {
#ifdef SEAL_POLY_ARITH_USE_SIMD
            /*
            Modular addition, subtraction, and negation of vectors of 64-bit integers less than a modulus m of at most
            61 bits. The selections are vector operations, so they have no branches.
            */
#if defined(__aarch64__)
            struct SIMD
            {
                using vec = uint64x2_t;
                static constexpr size_t lanes = 2;

                static vec load(const uint64_t *p)
                {
                    return vld1q_u64(p);
                }

                static void store(uint64_t *p, vec x)
                {
                    vst1q_u64(p, x);
                }

                static vec set1(uint64_t x)
                {
                    return vdupq_n_u64(x);
                }

                static vec add_mod(vec a, vec b, vec m)
                {
                    const vec s = vaddq_u64(a, b);
                    return vbslq_u64(vcltq_u64(s, m), s, vsubq_u64(s, m));
                }

                static vec sub_mod(vec a, vec b, vec m)
                {
                    return vaddq_u64(vsubq_u64(a, b), vandq_u64(vcltq_u64(a, b), m));
                }

                static vec negate_mod(vec a, vec m)
                {
                    return vandq_u64(vsubq_u64(m, a), vtstq_u64(a, a));
                }
            };
#elif defined(SEAL_USE_WASM_KERNELS)
            struct SIMD
            {
                using vec = v128_t;
                static constexpr size_t lanes = 2;

                static vec load(const uint64_t *p)
                {
                    return wasm_v128_load(p);
                }

                static void store(uint64_t *p, vec x)
                {
                    wasm_v128_store(p, x);
                }

                static vec set1(uint64_t x)
                {
                    return wasm_i64x2_splat(x);
                }

                // For reduced inputs, a + b - m and a - b are in [-m, m).
                static vec normalize(vec diff, vec m)
                {
                    return wasm_i64x2_add(diff, wasm_v128_and(wasm_i64x2_shr(diff, 63), m));
                }

                static vec add_mod(vec a, vec b, vec m)
                {
                    return normalize(wasm_i64x2_sub(wasm_i64x2_add(a, b), m), m);
                }

                static vec sub_mod(vec a, vec b, vec m)
                {
                    return normalize(wasm_i64x2_sub(a, b), m);
                }

                static vec negate_mod(vec a, vec m)
                {
                    return wasm_v128_andnot(wasm_i64x2_sub(m, a), wasm_i64x2_eq(a, wasm_i64x2_splat(0)));
                }
            };
#elif defined(__AVX512F__)
            // In add_mod and sub_mod, the candidate that is not the result either is the result plus m or has wrapped
            // around 2^64, so the result is the smaller candidate
            struct SIMD
            {
                using vec = __m512i;
                static constexpr size_t lanes = 8;

                static vec load(const uint64_t *p)
                {
                    return _mm512_loadu_si512(p);
                }

                static void store(uint64_t *p, vec x)
                {
                    _mm512_storeu_si512(p, x);
                }

                static vec set1(uint64_t x)
                {
                    return _mm512_set1_epi64(static_cast<long long>(x));
                }

                static vec add_mod(vec a, vec b, vec m)
                {
                    const vec s = _mm512_add_epi64(a, b);
                    return _mm512_min_epu64(s, _mm512_sub_epi64(s, m));
                }

                static vec sub_mod(vec a, vec b, vec m)
                {
                    const vec d = _mm512_sub_epi64(a, b);
                    return _mm512_min_epu64(d, _mm512_add_epi64(d, m));
                }

                static vec negate_mod(vec a, vec m)
                {
                    return _mm512_maskz_sub_epi64(_mm512_test_epi64_mask(a, a), m, a);
                }
            };
#elif defined(__AVX2__)
            // All values are less than 2^63, so signed comparisons are correct
            struct SIMD
            {
                using vec = __m256i;
                static constexpr size_t lanes = 4;

                static vec load(const uint64_t *p)
                {
                    return _mm256_loadu_si256(reinterpret_cast<const __m256i *>(p));
                }

                static void store(uint64_t *p, vec x)
                {
                    _mm256_storeu_si256(reinterpret_cast<__m256i *>(p), x);
                }

                static vec set1(uint64_t x)
                {
                    return _mm256_set1_epi64x(static_cast<long long>(x));
                }

                static vec add_mod(vec a, vec b, vec m)
                {
                    const vec s = _mm256_add_epi64(a, b);
                    return _mm256_blendv_epi8(_mm256_sub_epi64(s, m), s, _mm256_cmpgt_epi64(m, s));
                }

                static vec sub_mod(vec a, vec b, vec m)
                {
                    return _mm256_add_epi64(_mm256_sub_epi64(a, b), _mm256_and_si256(_mm256_cmpgt_epi64(b, a), m));
                }

                static vec negate_mod(vec a, vec m)
                {
                    return _mm256_andnot_si256(_mm256_cmpeq_epi64(a, _mm256_setzero_si256()), _mm256_sub_epi64(m, a));
                }
            };
#else
            // SSE2 has no 64-bit comparisons; for x and y less than 2^63, x - y has its most significant bit set
            // exactly when x < y
            struct SIMD
            {
                using vec = __m128i;
                static constexpr size_t lanes = 2;

                static vec load(const uint64_t *p)
                {
                    return _mm_loadu_si128(reinterpret_cast<const __m128i *>(p));
                }

                static void store(uint64_t *p, vec x)
                {
                    _mm_storeu_si128(reinterpret_cast<__m128i *>(p), x);
                }

                static vec set1(uint64_t x)
                {
                    return _mm_set1_epi64x(static_cast<long long>(x));
                }

                // Returns 2^64 - 1 in the lanes whose most significant bit is set, and 0 in the others
                static vec sign_mask(vec x)
                {
                    return _mm_srai_epi32(_mm_shuffle_epi32(x, _MM_SHUFFLE(3, 3, 1, 1)), 31);
                }

                static vec add_mod(vec a, vec b, vec m)
                {
                    const vec t = _mm_sub_epi64(_mm_add_epi64(a, b), m);
                    return _mm_add_epi64(t, _mm_and_si128(sign_mask(t), m));
                }

                static vec sub_mod(vec a, vec b, vec m)
                {
                    const vec d = _mm_sub_epi64(a, b);
                    return _mm_add_epi64(d, _mm_and_si128(sign_mask(d), m));
                }

                static vec negate_mod(vec a, vec m)
                {
                    return _mm_and_si128(_mm_sub_epi64(m, a), sign_mask(_mm_sub_epi64(_mm_setzero_si128(), a)));
                }
            };
#endif

            // Calls f(i) for i = 0, lanes, 2 * lanes, ... while a whole vector remains, two calls per iteration, and
            // returns the number of coefficients done
            template <typename F>
            size_t for_each_vector(size_t coeff_count, F &&f)
            {
                size_t i = 0;
                for (; i + 2 * SIMD::lanes <= coeff_count; i += 2 * SIMD::lanes)
                {
                    f(i);
                    f(i + SIMD::lanes);
                }
                if (i + SIMD::lanes <= coeff_count)
                {
                    f(i);
                    i += SIMD::lanes;
                }
                return i;
            }

            // Each returns the number of coefficients done; the caller does the rest. result may be an operand, but
            // must not otherwise overlap one. With Intel HEXL, addition and subtraction use Intel HEXL instead.
#ifndef SEAL_USE_INTEL_HEXL
            size_t add_poly_coeffmod_simd(
                const uint64_t *operand1, const uint64_t *operand2, size_t coeff_count, uint64_t modulus,
                uint64_t *result)
            {
                const SIMD::vec m = SIMD::set1(modulus);
                return for_each_vector(coeff_count, [&](size_t i) {
                    SIMD::store(result + i, SIMD::add_mod(SIMD::load(operand1 + i), SIMD::load(operand2 + i), m));
                });
            }

            size_t sub_poly_coeffmod_simd(
                const uint64_t *operand1, const uint64_t *operand2, size_t coeff_count, uint64_t modulus,
                uint64_t *result)
            {
                const SIMD::vec m = SIMD::set1(modulus);
                return for_each_vector(coeff_count, [&](size_t i) {
                    SIMD::store(result + i, SIMD::sub_mod(SIMD::load(operand1 + i), SIMD::load(operand2 + i), m));
                });
            }
#endif

            size_t negate_poly_coeffmod_simd(
                const uint64_t *poly, size_t coeff_count, uint64_t modulus, uint64_t *result)
            {
                const SIMD::vec m = SIMD::set1(modulus);
                return for_each_vector(
                    coeff_count, [&](size_t i) { SIMD::store(result + i, SIMD::negate_mod(SIMD::load(poly + i), m)); });
            }
#endif
        } // namespace

        void modulo_poly_coeffs(ConstCoeffIter poly, std::size_t coeff_count, const Modulus &modulus, CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!poly && coeff_count > 0)
            {
                throw std::invalid_argument("poly");
            }
            if (!result && coeff_count > 0)
            {
                throw std::invalid_argument("result");
            }
            if (modulus.is_zero())
            {
                throw std::invalid_argument("modulus");
            }
#endif

#ifdef SEAL_USE_INTEL_HEXL
            // Intel HEXL reduces arbitrary 64-bit input correctly only modulo moduli of at least 14 bits, and it does
            // not accept empty input
            if (modulus.bit_count() >= 14 && coeff_count > 0)
            {
                intel::hexl::EltwiseReduceMod(result, poly, coeff_count, modulus.value(), modulus.value(), 1);
                return;
            }
#endif
            // Local copies, since result may alias modulus
            const uint64_t modulus_value = modulus.value();
            const uint64_t const_ratio_1 = modulus.const_ratio()[1];
            const uint64_t *in = poly.ptr();
            uint64_t *out = result.ptr();
            for (size_t i = 0; i < coeff_count; i++)
            {
                unsigned long long q;
                multiply_uint64_hw64(in[i], const_ratio_1, &q);
                out[i] = sub_if_ge_uint64(in[i] - q * modulus_value, modulus_value);
            }
        }

        void add_poly_coeffmod(
            ConstCoeffIter operand1, ConstCoeffIter operand2, std::size_t coeff_count, const Modulus &modulus,
            CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!operand1 && coeff_count > 0)
            {
                throw std::invalid_argument("operand1");
            }
            if (!operand2 && coeff_count > 0)
            {
                throw std::invalid_argument("operand2");
            }
            if (modulus.is_zero())
            {
                throw std::invalid_argument("modulus");
            }
            if (!result && coeff_count > 0)
            {
                throw std::invalid_argument("result");
            }
#endif
            const uint64_t modulus_value = modulus.value();

#ifdef SEAL_USE_INTEL_HEXL
            // Intel HEXL does not accept empty input
            if (coeff_count > 0)
            {
                intel::hexl::EltwiseAddMod(&result[0], &operand1[0], &operand2[0], coeff_count, modulus_value);
            }
#else
#ifdef SEAL_DEBUG
            for (size_t i = 0; i < coeff_count; i++)
            {
                if (operand1[i] >= modulus_value)
                {
                    throw std::invalid_argument("operand1");
                }
                if (operand2[i] >= modulus_value)
                {
                    throw std::invalid_argument("operand2");
                }
            }
#endif
            const uint64_t *op1 = operand1.ptr();
            const uint64_t *op2 = operand2.ptr();
            uint64_t *res = result.ptr();
            size_t i = 0;
#ifdef SEAL_POLY_ARITH_USE_SIMD
            i = add_poly_coeffmod_simd(op1, op2, coeff_count, modulus_value, res);
#endif
            for (; i < coeff_count; i++)
            {
                const uint64_t sum = op1[i] + op2[i];
                res[i] = select_uint64(sum >= modulus_value, sum - modulus_value, sum);
            }
#endif
        }

        void sub_poly_coeffmod(
            ConstCoeffIter operand1, ConstCoeffIter operand2, std::size_t coeff_count, const Modulus &modulus,
            CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!operand1 && coeff_count > 0)
            {
                throw std::invalid_argument("operand1");
            }
            if (!operand2 && coeff_count > 0)
            {
                throw std::invalid_argument("operand2");
            }
            if (modulus.is_zero())
            {
                throw std::invalid_argument("modulus");
            }
            if (!result && coeff_count > 0)
            {
                throw std::invalid_argument("result");
            }
#endif

            const uint64_t modulus_value = modulus.value();
#ifdef SEAL_USE_INTEL_HEXL
            // Intel HEXL does not accept empty input
            if (coeff_count > 0)
            {
                intel::hexl::EltwiseSubMod(result, operand1, operand2, coeff_count, modulus_value);
            }
#else
#ifdef SEAL_DEBUG
            for (size_t i = 0; i < coeff_count; i++)
            {
                if (operand1[i] >= modulus_value)
                {
                    throw std::invalid_argument("operand1");
                }
                if (operand2[i] >= modulus_value)
                {
                    throw std::invalid_argument("operand2");
                }
            }
#endif
            const uint64_t *op1 = operand1.ptr();
            const uint64_t *op2 = operand2.ptr();
            uint64_t *res = result.ptr();
            size_t i = 0;
#ifdef SEAL_POLY_ARITH_USE_SIMD
            i = sub_poly_coeffmod_simd(op1, op2, coeff_count, modulus_value, res);
#endif
            for (; i < coeff_count; i++)
            {
                unsigned long long temp_result;
                std::int64_t borrow = sub_uint64(op1[i], op2[i], &temp_result);
                res[i] = temp_result + (modulus_value & static_cast<std::uint64_t>(-borrow));
            }
#endif
        }

        void negate_poly_coeffmod(
            ConstCoeffIter poly, std::size_t coeff_count, const Modulus &modulus, CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!poly && coeff_count > 0)
            {
                throw std::invalid_argument("poly");
            }
            if (modulus.is_zero())
            {
                throw std::invalid_argument("modulus");
            }
            if (!result && coeff_count > 0)
            {
                throw std::invalid_argument("result");
            }
#endif
            const uint64_t modulus_value = modulus.value();
#ifdef SEAL_DEBUG
            for (size_t i = 0; i < coeff_count; i++)
            {
                if (poly[i] >= modulus_value)
                {
                    throw std::out_of_range("poly");
                }
            }
#endif
            const uint64_t *in = poly.ptr();
            uint64_t *out = result.ptr();
            size_t i = 0;
#ifdef SEAL_POLY_ARITH_USE_SIMD
            i = negate_poly_coeffmod_simd(in, coeff_count, modulus_value, out);
#endif
            for (; i < coeff_count; i++)
            {
                const std::int64_t non_zero = (in[i] != 0);
                out[i] = (modulus_value - in[i]) & static_cast<std::uint64_t>(-non_zero);
            }
        }

        void add_poly_scalar_coeffmod(
            ConstCoeffIter poly, size_t coeff_count, uint64_t scalar, const Modulus &modulus, CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!poly && coeff_count > 0)
            {
                throw invalid_argument("poly");
            }
            if (!result && coeff_count > 0)
            {
                throw invalid_argument("result");
            }
            if (modulus.is_zero())
            {
                throw invalid_argument("modulus");
            }
            if (scalar >= modulus.value())
            {
                throw invalid_argument("scalar");
            }
#endif

#ifdef SEAL_USE_INTEL_HEXL
            // Intel HEXL does not accept empty input
            if (coeff_count > 0)
            {
                intel::hexl::EltwiseAddMod(result, poly, scalar, coeff_count, modulus.value());
            }
#else
            SEAL_ITERATE(iter(poly, result), coeff_count, [&](auto I) {
                const uint64_t x = get<0>(I);
                get<1>(I) = add_uint_mod(x, scalar, modulus);
            });
#endif
        }

        void sub_poly_scalar_coeffmod(
            ConstCoeffIter poly, size_t coeff_count, uint64_t scalar, const Modulus &modulus, CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!poly && coeff_count > 0)
            {
                throw invalid_argument("poly");
            }
            if (!result && coeff_count > 0)
            {
                throw invalid_argument("result");
            }
            if (modulus.is_zero())
            {
                throw invalid_argument("modulus");
            }
            if (scalar >= modulus.value())
            {
                throw invalid_argument("scalar");
            }
#endif

#ifdef SEAL_USE_INTEL_HEXL
            // Intel HEXL does not accept empty input
            if (coeff_count > 0)
            {
                intel::hexl::EltwiseSubMod(result, poly, scalar, coeff_count, modulus.value());
            }
#else
            SEAL_ITERATE(iter(poly, result), coeff_count, [&](auto I) {
                const uint64_t x = get<0>(I);
                get<1>(I) = sub_uint_mod(x, scalar, modulus);
            });
#endif
        }

        void multiply_poly_scalar_coeffmod(
            ConstCoeffIter poly, size_t coeff_count, MultiplyUIntModOperand scalar, const Modulus &modulus,
            CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!poly && coeff_count > 0)
            {
                throw invalid_argument("poly");
            }
            if (!result && coeff_count > 0)
            {
                throw invalid_argument("result");
            }
            if (modulus.is_zero())
            {
                throw invalid_argument("modulus");
            }
#endif

#ifdef SEAL_USE_INTEL_HEXL
            // Intel HEXL does not accept empty input
            if (coeff_count > 0)
            {
                intel::hexl::EltwiseFMAMod(
                    &result[0], &poly[0], scalar.operand, nullptr, coeff_count, modulus.value(), 8);
            }
#else
            // Local copies, since result may alias modulus
            const uint64_t modulus_value = modulus.value();
            const uint64_t *in = poly.ptr();
            uint64_t *out = result.ptr();
            for (size_t i = 0; i < coeff_count; i++)
            {
                unsigned long long q;
                multiply_uint64_hw64(in[i], scalar.quotient, &q);
                out[i] = sub_if_ge_uint64(scalar.operand * in[i] - q * modulus_value, modulus_value);
            }
#endif
        }

        void dyadic_product_coeffmod(
            ConstCoeffIter operand1, ConstCoeffIter operand2, size_t coeff_count, const Modulus &modulus,
            CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!operand1)
            {
                throw invalid_argument("operand1");
            }
            if (!operand2)
            {
                throw invalid_argument("operand2");
            }
            if (!result)
            {
                throw invalid_argument("result");
            }
            if (coeff_count == 0)
            {
                throw invalid_argument("coeff_count");
            }
            if (modulus.is_zero())
            {
                throw invalid_argument("modulus");
            }
#endif
#ifdef SEAL_USE_INTEL_HEXL
            intel::hexl::EltwiseMultMod(&result[0], &operand1[0], &operand2[0], coeff_count, modulus.value(), 4);
#else
            // Local copies, since result may alias modulus
            const uint64_t modulus_value = modulus.value();
            const uint64_t const_ratio_0 = modulus.const_ratio()[0];
            const uint64_t const_ratio_1 = modulus.const_ratio()[1];
            const uint64_t r64 = two_pow_64_mod(modulus);

            const uint64_t *op1 = operand1.ptr();
            const uint64_t *op2 = operand2.ptr();
            uint64_t *res = result.ptr();
            for (size_t i = 0; i < coeff_count; i++)
            {
                unsigned long long z[2];
                multiply_uint64(op1[i], op2[i], z);
                res[i] = barrett_reduce_128_precomputed(z[0], z[1], modulus_value, r64, const_ratio_0, const_ratio_1);
            }
#endif
        }

#if !defined(SEAL_USE_INTEL_HEXL) || defined(SEAL_USE_WASM_KERNELS)
        namespace
        {
            // Returns floor(b * 2^64 / p) or one less, for b < p, given floor(2^128 / p) = ratio_hi * 2^64 + ratio_lo.
            // A Shoup multiplication by b with this quotient gives a result in [0, 3p).
            SEAL_NODISCARD SEAL_FORCE_INLINE uint64_t
            shoup_quotient_from_ratio(uint64_t b, uint64_t ratio_lo, uint64_t ratio_hi) noexcept
            {
                unsigned long long t;
                multiply_uint64_hw64(b, ratio_lo, &t);
                return b * ratio_hi + static_cast<uint64_t>(t);
            }
        } // namespace
#endif

        void dyadic_product_add_coeffmod(
            ConstCoeffIter operand1, ConstCoeffIter operand2, ConstCoeffIter addend, size_t coeff_count,
            const Modulus &modulus, CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!operand1)
            {
                throw invalid_argument("operand1");
            }
            if (!operand2)
            {
                throw invalid_argument("operand2");
            }
            if (!addend)
            {
                throw invalid_argument("addend");
            }
            if (!result)
            {
                throw invalid_argument("result");
            }
            if (coeff_count == 0)
            {
                throw invalid_argument("coeff_count");
            }
            if (modulus.is_zero())
            {
                throw invalid_argument("modulus");
            }
            for (size_t i = 0; i < coeff_count; i++)
            {
                if (operand2[i] >= modulus.value())
                {
                    throw invalid_argument("operand2");
                }
                if (addend[i] >= modulus.value())
                {
                    throw invalid_argument("addend");
                }
            }
#endif
#ifdef SEAL_USE_INTEL_HEXL
            intel::hexl::EltwiseMultMod(&result[0], &operand1[0], &operand2[0], coeff_count, modulus.value(), 4);
            intel::hexl::EltwiseAddMod(&result[0], &result[0], &addend[0], coeff_count, modulus.value());
#else
            // Local copies, since result may alias modulus
            const uint64_t modulus_value = modulus.value();
            const uint64_t two_modulus_value = modulus_value << 1;
            const uint64_t const_ratio_0 = modulus.const_ratio()[0];
            const uint64_t const_ratio_1 = modulus.const_ratio()[1];

            const uint64_t *a = operand1.ptr();
            const uint64_t *b = operand2.ptr();
            const uint64_t *c = addend.ptr();
            uint64_t *r = result.ptr();
            for (size_t i = 0; i < coeff_count; i++)
            {
                const uint64_t bi = b[i];
                const uint64_t w = shoup_quotient_from_ratio(bi, const_ratio_0, const_ratio_1);

                // The Shoup product is in [0, 3p), so the sum is in [0, 4p)
                const uint64_t x = a[i];
                unsigned long long q;
                multiply_uint64_hw64(x, w, &q);
                const uint64_t sum = (x * bi - static_cast<uint64_t>(q) * modulus_value) + c[i];
                r[i] = sub_if_ge_uint64(sub_if_ge_uint64(sum, two_modulus_value), modulus_value);
            }
#endif
        }

        void dyadic_product_shared_coeffmod(
            ConstCoeffIter operand1, ConstCoeffIter operand2, ConstCoeffIter shared, size_t coeff_count,
            const Modulus &modulus, CoeffIter result1, CoeffIter result2)
        {
#ifdef SEAL_DEBUG
            if (!operand1)
            {
                throw invalid_argument("operand1");
            }
            if (!operand2)
            {
                throw invalid_argument("operand2");
            }
            if (!shared)
            {
                throw invalid_argument("shared");
            }
            if (!result1)
            {
                throw invalid_argument("result1");
            }
            if (!result2)
            {
                throw invalid_argument("result2");
            }
            if (coeff_count == 0)
            {
                throw invalid_argument("coeff_count");
            }
            if (modulus.is_zero())
            {
                throw invalid_argument("modulus");
            }
            for (size_t i = 0; i < coeff_count; i++)
            {
                if (shared[i] >= modulus.value())
                {
                    throw invalid_argument("shared");
                }
            }
#endif
#ifdef SEAL_USE_INTEL_HEXL
            intel::hexl::EltwiseMultMod(&result1[0], &operand1[0], &shared[0], coeff_count, modulus.value(), 4);
            intel::hexl::EltwiseMultMod(&result2[0], &operand2[0], &shared[0], coeff_count, modulus.value(), 4);
#else
            // Local copies, since result1 and result2 may alias modulus
            const uint64_t modulus_value = modulus.value();
            const uint64_t two_modulus_value = modulus_value << 1;
            const uint64_t const_ratio_0 = modulus.const_ratio()[0];
            const uint64_t const_ratio_1 = modulus.const_ratio()[1];

            const uint64_t *a1 = operand1.ptr();
            const uint64_t *a2 = operand2.ptr();
            const uint64_t *b = shared.ptr();
            uint64_t *r1 = result1.ptr();
            uint64_t *r2 = result2.ptr();
            for (size_t i = 0; i < coeff_count; i++)
            {
                // One Shoup quotient for both products
                const uint64_t bi = b[i];
                const uint64_t w = shoup_quotient_from_ratio(bi, const_ratio_0, const_ratio_1);

                // Shoup products in [0, 3p)
                const uint64_t x1 = a1[i];
                const uint64_t x2 = a2[i];
                unsigned long long q1, q2;
                multiply_uint64_hw64(x1, w, &q1);
                multiply_uint64_hw64(x2, w, &q2);
                const uint64_t s1 = x1 * bi - static_cast<uint64_t>(q1) * modulus_value;
                const uint64_t s2 = x2 * bi - static_cast<uint64_t>(q2) * modulus_value;

                r1[i] = sub_if_ge_uint64(sub_if_ge_uint64(s1, two_modulus_value), modulus_value);
                r2[i] = sub_if_ge_uint64(sub_if_ge_uint64(s2, two_modulus_value), modulus_value);
            }
#endif
        }

#ifdef SEAL_USE_WASM_KERNELS
        namespace
        {
            SEAL_FORCE_INLINE uint64_t dyadic_product_lazy(uint64_t x, uint64_t y, uint64_t quotient, uint64_t p)
            {
                unsigned long long high;
                multiply_uint64_hw64(x, quotient, &high);
                return x * y - static_cast<uint64_t>(high) * p;
            }

            // Cache all input components before writing a coefficient, including for in-place products.
            SEAL_FORCE_INLINE void tensor_product_coeffmod_kernel(
                const uint64_t *const *operand1, size_t operand1_size, const uint64_t *const *operand2,
                size_t operand2_size, size_t coeff_count, const Modulus &modulus, uint64_t *const *result,
                uint64_t *workspace)
            {
                const size_t result_size = operand1_size + operand2_size - 1;
                const uint64_t p = modulus.value(), two_p = p << 1, four_p = p << 2;
                const uint64_t ratio_lo = modulus.const_ratio()[0], ratio_hi = modulus.const_ratio()[1];
                uint64_t *operand1_coeffs = workspace;
                uint64_t *operand2_coeffs = operand1_coeffs + operand1_size;
                uint64_t *quotients = operand2_coeffs + operand2_size;
                for (size_t i = 0; i < coeff_count; i++)
                {
                    for (size_t j = 0; j < operand1_size; j++)
                    {
                        operand1_coeffs[j] = operand1[j][i];
                    }
                    for (size_t j = 0; j < operand2_size; j++)
                    {
                        operand2_coeffs[j] = barrett_reduce_64(operand2[j][i], modulus);
                        quotients[j] = shoup_quotient_from_ratio(operand2_coeffs[j], ratio_lo, ratio_hi);
                    }
                    for (size_t k = 0; k < result_size; k++)
                    {
                        size_t first = k < operand2_size ? 0 : k - operand2_size + 1;
                        const size_t last = min(k, operand1_size - 1);
                        uint64_t sum = 0;
                        for (; first < last; first += 2)
                        {
                            const size_t j = k - first;
                            // Each product is below 3p. The reduced accumulator plus two products is
                            // below 7p, which fits in a word for SEAL's at-most-61-bit moduli.
                            sum += dyadic_product_lazy(operand1_coeffs[first], operand2_coeffs[j], quotients[j], p) +
                                   dyadic_product_lazy(
                                       operand1_coeffs[first + 1], operand2_coeffs[j - 1], quotients[j - 1], p);
                            sum = sub_if_ge_uint64(sub_if_ge_uint64(sub_if_ge_uint64(sum, four_p), two_p), p);
                        }
                        if (first == last)
                        {
                            const size_t j = k - first;
                            sum += dyadic_product_lazy(operand1_coeffs[first], operand2_coeffs[j], quotients[j], p);
                            sum = sub_if_ge_uint64(sub_if_ge_uint64(sum, two_p), p);
                        }
                        result[k][i] = sum;
                    }
                }
            }
        } // namespace

        void tensor_product_size2_coeffmod(
            ConstCoeffIter a0, ConstCoeffIter a1, ConstCoeffIter b0, ConstCoeffIter b1, size_t coeff_count,
            const Modulus &modulus, CoeffIter r0, CoeffIter r1, CoeffIter r2)
        {
#ifdef SEAL_DEBUG
            if (!a0 || !a1 || !b0 || !b1 || !r0 || !r1 || !r2)
            {
                throw invalid_argument("null coefficient iterator");
            }
            if (!coeff_count)
            {
                throw invalid_argument("coeff_count");
            }
            if (modulus.is_zero())
            {
                throw invalid_argument("modulus");
            }
#endif
            const array<const uint64_t *, 2> a{ a0.ptr(), a1.ptr() }, b{ b0.ptr(), b1.ptr() };
            const array<uint64_t *, 3> r{ r0.ptr(), r1.ptr(), r2.ptr() };
            array<uint64_t, 6> workspace;
            tensor_product_coeffmod_kernel(
                a.data(), 2, b.data(), 2, coeff_count, modulus, r.data(), workspace.data());
        }

        void square_size2_coeffmod(PolyIter encrypted, size_t modulus_count, ConstModulusIter moduli)
        {
            const size_t count = encrypted.poly_modulus_degree();
#ifdef SEAL_DEBUG
            if (!encrypted || !moduli)
            {
                throw invalid_argument("null square iterator");
            }
            if (!count || !modulus_count)
            {
                throw invalid_argument("empty square");
            }
            if (encrypted.coeff_modulus_size() != modulus_count)
            {
                throw invalid_argument("incompatible square iterator");
            }
            for (size_t j = 0; j < modulus_count; ++j)
            {
                if (moduli[j].is_zero())
                {
                    throw invalid_argument("modulus");
                }
            }
#endif
            for (size_t j = 0; j < modulus_count; ++j)
            {
                const uint64_t p = moduli[j].value();
                const auto ratio = moduli[j].const_ratio();
                auto c0 = encrypted[0][j], c1 = encrypted[1][j], c2 = encrypted[2][j];
                const uint64_t r64 = two_pow_64_mod(moduli[j]);
                auto product = [&](uint64_t x, uint64_t y) {
                    unsigned long long z[2];
                    multiply_uint64(x, y, z);
                    return barrett_reduce_128_precomputed(z[0], z[1], p, r64, ratio[0], ratio[1]);
                };
                for (size_t i = 0; i < count; ++i)
                {
                    const uint64_t x = c0[i], y = c1[i];
                    c0[i] = product(x, x);
                    c2[i] = product(y, y);
                    c1[i] = sub_if_ge_uint64(2 * product(x, y), p);
                }
            }
        }

        void tensor_product_coeffmod(
            ConstPolyIter operand1, size_t operand1_size, ConstPolyIter operand2, size_t operand2_size,
            size_t coeff_modulus_size, ConstModulusIter modulus, PolyIter result, MemoryPool &pool)
        {
            const size_t coeff_count = result.poly_modulus_degree();
#ifdef SEAL_DEBUG
            if (!operand1 || !operand2 || !result || !modulus)
            {
                throw invalid_argument("null tensor-product iterator");
            }
            if (!operand1_size || !operand2_size || !coeff_count || !coeff_modulus_size)
            {
                throw invalid_argument("empty tensor product");
            }
            if (operand1.poly_modulus_degree() != coeff_count || operand2.poly_modulus_degree() != coeff_count ||
                operand1.coeff_modulus_size() != coeff_modulus_size ||
                operand2.coeff_modulus_size() != coeff_modulus_size ||
                result.coeff_modulus_size() != coeff_modulus_size)
            {
                throw invalid_argument("incompatible tensor-product iterators");
            }
            for (size_t j = 0; j < coeff_modulus_size; j++)
            {
                if (modulus[j].is_zero())
                {
                    throw invalid_argument("modulus");
                }
            }
#endif
            const size_t result_size = sub_safe(add_safe(operand1_size, operand2_size), size_t(1));
            // Reuse each prepared right-hand coefficient across as many products as possible.
            if (operand1_size < operand2_size)
            {
                swap(operand1, operand2);
                swap(operand1_size, operand2_size);
            }
            auto operand1_ptrs = allocate<const uint64_t *>(operand1_size, pool);
            auto operand2_ptrs = allocate<const uint64_t *>(operand2_size, pool);
            auto result_ptrs = allocate<uint64_t *>(result_size, pool);
            auto workspace = allocate_uint(add_safe(operand1_size, mul_safe(size_t(2), operand2_size)), pool);
            for (size_t j = 0; j < coeff_modulus_size; j++)
            {
                for (size_t k = 0; k < operand1_size; k++)
                {
                    operand1_ptrs[k] = operand1[k][j].ptr();
                }
                for (size_t k = 0; k < operand2_size; k++)
                {
                    operand2_ptrs[k] = operand2[k][j].ptr();
                }
                for (size_t k = 0; k < result_size; k++)
                {
                    result_ptrs[k] = result[k][j].ptr();
                }
                tensor_product_coeffmod_kernel(
                    operand1_ptrs.get(), operand1_size, operand2_ptrs.get(), operand2_size, coeff_count, modulus[j],
                    result_ptrs.get(), workspace.get());
            }
        }
#endif

        uint64_t poly_infty_norm_coeffmod(ConstCoeffIter operand, size_t coeff_count, const Modulus &modulus)
        {
#ifdef SEAL_DEBUG
            if (!operand && coeff_count > 0)
            {
                throw invalid_argument("operand");
            }
            if (modulus.is_zero())
            {
                throw invalid_argument("modulus");
            }
#endif
            // Construct negative threshold (first negative modulus value) to compute absolute values of coeffs.
            uint64_t modulus_neg_threshold = (modulus.value() + 1) >> 1;

            // Mod out the poly coefficients and choose a symmetric representative from
            // [-modulus,modulus). Keep track of the max.
            uint64_t result = 0;
            SEAL_ITERATE(operand, coeff_count, [&](auto I) {
                uint64_t poly_coeff = barrett_reduce_64(I, modulus);
                if (poly_coeff >= modulus_neg_threshold)
                {
                    poly_coeff = modulus.value() - poly_coeff;
                }
                if (poly_coeff > result)
                {
                    result = poly_coeff;
                }
            });

            return result;
        }

        void negacyclic_shift_poly_coeffmod(
            ConstCoeffIter poly, size_t coeff_count, size_t shift, const Modulus &modulus, CoeffIter result)
        {
#ifdef SEAL_DEBUG
            if (!poly)
            {
                throw invalid_argument("poly");
            }
            if (!result)
            {
                throw invalid_argument("result");
            }
            if (poly == result)
            {
                throw invalid_argument("result cannot point to the same value as poly");
            }
            if (modulus.is_zero())
            {
                throw invalid_argument("modulus");
            }
            if (util::get_power_of_two(static_cast<uint64_t>(coeff_count)) < 0)
            {
                throw invalid_argument("coeff_count");
            }
            if (shift >= coeff_count)
            {
                throw invalid_argument("shift");
            }
#endif
            // Nothing to do
            if (shift == 0)
            {
                set_uint(poly, coeff_count, result);
                return;
            }

            uint64_t index_raw = shift;
            uint64_t coeff_count_mod_mask = static_cast<uint64_t>(coeff_count) - 1;
            for (size_t i = 0; i < coeff_count; i++, poly++, index_raw++)
            {
                uint64_t index = index_raw & coeff_count_mod_mask;
                if (!(index_raw & static_cast<uint64_t>(coeff_count)) || !*poly)
                {
                    result[index] = *poly;
                }
                else
                {
                    result[index] = modulus.value() - *poly;
                }
            }
        }
    } // namespace util
} // namespace seal
