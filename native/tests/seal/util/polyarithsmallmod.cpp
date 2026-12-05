// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

#include "seal/util/defines.h"
#include "seal/util/polyarithsmallmod.h"
#include "seal/util/polycore.h"
#include "seal/util/uintarithsmallmod.h"
#include "seal/util/uintcore.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <random>
#include <vector>
#include "gtest/gtest.h"

using namespace seal;
using namespace seal::util;
using namespace std;

namespace sealtest
{
    namespace util
    {
        TEST(PolyArithSmallMod, ModuloPolyCoeffs)
        {
            MemoryPool &pool = *global_variables::global_memory_pool;
            {
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly, 3, pool);
                auto modulus(allocate_uint(2, pool));
                poly[0] = 2;
                poly[1] = 15;
                poly[2] = 77;
                Modulus mod(15);
                modulo_poly_coeffs(poly, 3, mod, poly);
                ASSERT_EQ(2ULL, poly[0]);
                ASSERT_EQ(0ULL, poly[1]);
                ASSERT_EQ(2ULL, poly[2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly, 3, 2, pool);
                auto modulus(allocate_uint(2, pool));
                poly[0][0] = 2;
                poly[0][1] = 15;
                poly[0][2] = 77;
                poly[1][0] = 2;
                poly[1][1] = 15;
                poly[1][2] = 77;
                vector<Modulus> mod{ 15, 3 };
                modulo_poly_coeffs(poly, 2, mod, poly);
                ASSERT_EQ(0ULL, poly[0][1]);
                ASSERT_EQ(2ULL, poly[0][2]);
                ASSERT_EQ(2ULL, poly[0][0]);
                ASSERT_EQ(2ULL, poly[1][0]);
                ASSERT_EQ(0ULL, poly[1][1]);
                ASSERT_EQ(2ULL, poly[1][2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly, 2, 3, 2, pool);
                auto modulus(allocate_uint(2, pool));
                poly[0][0][0] = 2;
                poly[0][0][1] = 15;
                poly[0][0][2] = 77;
                poly[0][1][0] = 2;
                poly[0][1][1] = 15;
                poly[0][1][2] = 77;
                poly[1][0][0] = 2;
                poly[1][0][1] = 15;
                poly[1][0][2] = 77;
                poly[1][1][0] = 2;
                poly[1][1][1] = 15;
                poly[1][1][2] = 77;
                vector<Modulus> mod{ 15, 3 };
                modulo_poly_coeffs(poly, 2, mod, poly);
                ASSERT_EQ(2ULL, poly[0][0][0]);
                ASSERT_EQ(0ULL, poly[0][0][1]);
                ASSERT_EQ(2ULL, poly[0][0][2]);
                ASSERT_EQ(2ULL, poly[0][1][0]);
                ASSERT_EQ(0ULL, poly[0][1][1]);
                ASSERT_EQ(2ULL, poly[0][1][2]);
                ASSERT_EQ(2ULL, poly[1][0][0]);
                ASSERT_EQ(0ULL, poly[1][0][1]);
                ASSERT_EQ(2ULL, poly[1][0][2]);
                ASSERT_EQ(2ULL, poly[1][1][0]);
                ASSERT_EQ(0ULL, poly[1][1][1]);
                ASSERT_EQ(2ULL, poly[1][1][2]);
            }
        }

        TEST(PolyArithSmallMod, NegatePolyCoeffMod)
        {
            MemoryPool &pool = *global_variables::global_memory_pool;
            {
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly, 3, pool);
                poly[0] = 2;
                poly[1] = 3;
                poly[2] = 4;
                Modulus mod(15);
                negate_poly_coeffmod(poly, 3, mod, poly);
                ASSERT_EQ(static_cast<uint64_t>(13), poly[0]);
                ASSERT_EQ(static_cast<uint64_t>(12), poly[1]);
                ASSERT_EQ(static_cast<uint64_t>(11), poly[2]);

                poly[0] = 2;
                poly[1] = 3;
                poly[2] = 4;
                mod = 0xFFFFFFFFFFFFFFULL;
                negate_poly_coeffmod(poly, 3, mod, poly);
                ASSERT_EQ(0xFFFFFFFFFFFFFDULL, poly[0]);
                ASSERT_EQ(0xFFFFFFFFFFFFFCULL, poly[1]);
                ASSERT_EQ(0xFFFFFFFFFFFFFBULL, poly[2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly, 3, 2, pool);
                poly[0][0] = 2;
                poly[0][1] = 3;
                poly[0][2] = 4;
                poly[1][0] = 2;
                poly[1][1] = 0;
                poly[1][2] = 1;
                vector<Modulus> mod{ 15, 3 };
                negate_poly_coeffmod(poly, 2, mod, poly);
                ASSERT_EQ(static_cast<uint64_t>(13), poly[0][0]);
                ASSERT_EQ(static_cast<uint64_t>(12), poly[0][1]);
                ASSERT_EQ(static_cast<uint64_t>(11), poly[0][2]);
                ASSERT_EQ(static_cast<uint64_t>(1), poly[1][0]);
                ASSERT_EQ(static_cast<uint64_t>(0), poly[1][1]);
                ASSERT_EQ(static_cast<uint64_t>(2), poly[1][2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly, 2, 3, 2, pool);
                poly[0][0][0] = 2;
                poly[0][0][1] = 3;
                poly[0][0][2] = 4;
                poly[0][1][0] = 2;
                poly[0][1][1] = 0;
                poly[0][1][2] = 1;
                poly[1][0][0] = 2;
                poly[1][0][1] = 3;
                poly[1][0][2] = 4;
                poly[1][1][0] = 2;
                poly[1][1][1] = 0;
                poly[1][1][2] = 1;
                vector<Modulus> mod{ 15, 3 };
                negate_poly_coeffmod(poly, 2, mod, poly);
                ASSERT_EQ(static_cast<uint64_t>(13), poly[0][0][0]);
                ASSERT_EQ(static_cast<uint64_t>(12), poly[0][0][1]);
                ASSERT_EQ(static_cast<uint64_t>(11), poly[0][0][2]);
                ASSERT_EQ(static_cast<uint64_t>(1), poly[0][1][0]);
                ASSERT_EQ(static_cast<uint64_t>(0), poly[0][1][1]);
                ASSERT_EQ(static_cast<uint64_t>(2), poly[0][1][2]);
                ASSERT_EQ(static_cast<uint64_t>(13), poly[1][0][0]);
                ASSERT_EQ(static_cast<uint64_t>(12), poly[1][0][1]);
                ASSERT_EQ(static_cast<uint64_t>(11), poly[1][0][2]);
                ASSERT_EQ(static_cast<uint64_t>(1), poly[1][1][0]);
                ASSERT_EQ(static_cast<uint64_t>(0), poly[1][1][1]);
                ASSERT_EQ(static_cast<uint64_t>(2), poly[1][1][2]);
            }
        }

        TEST(PolyArithSmallMod, AddPolyCoeffMod)
        {
            MemoryPool &pool = *global_variables::global_memory_pool;
            {
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly1, 3, pool);
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly2, 3, pool);
                poly1[0] = 1;
                poly1[1] = 3;
                poly1[2] = 4;
                poly2[0] = 1;
                poly2[1] = 2;
                poly2[2] = 4;
                Modulus mod(5);
                add_poly_coeffmod(poly1, poly2, 3, mod, poly1);
                ASSERT_EQ(2ULL, poly1[0]);
                ASSERT_EQ(0ULL, poly1[1]);
                ASSERT_EQ(3ULL, poly1[2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly1, 3, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly2, 3, 2, pool);
                poly1[0][0] = 1;
                poly1[0][1] = 3;
                poly1[0][2] = 4;
                poly1[1][0] = 0;
                poly1[1][1] = 1;
                poly1[1][2] = 2;

                poly2[0][0] = 1;
                poly2[0][1] = 2;
                poly2[0][2] = 4;
                poly2[1][0] = 2;
                poly2[1][1] = 1;
                poly2[1][2] = 0;

                vector<Modulus> mod{ 5, 3 };
                add_poly_coeffmod(poly1, poly2, 2, mod, poly1);

                ASSERT_EQ(2ULL, poly1[0][0]);
                ASSERT_EQ(0ULL, poly1[0][1]);
                ASSERT_EQ(3ULL, poly1[0][2]);
                ASSERT_EQ(2ULL, poly1[1][0]);
                ASSERT_EQ(2ULL, poly1[1][1]);
                ASSERT_EQ(2ULL, poly1[1][2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly1, 2, 3, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly2, 2, 3, 2, pool);
                poly1[0][0][0] = 1;
                poly1[0][0][1] = 3;
                poly1[0][0][2] = 4;
                poly1[0][1][0] = 0;
                poly1[0][1][1] = 1;
                poly1[0][1][2] = 2;
                poly1[1][0][0] = 2;
                poly1[1][0][1] = 4;
                poly1[1][0][2] = 0;
                poly1[1][1][0] = 1;
                poly1[1][1][1] = 2;
                poly1[1][1][2] = 0;

                poly2[0][0][0] = 1;
                poly2[0][0][1] = 2;
                poly2[0][0][2] = 4;
                poly2[0][1][0] = 2;
                poly2[0][1][1] = 1;
                poly2[0][1][2] = 0;
                poly2[1][0][0] = 2;
                poly2[1][0][1] = 4;
                poly2[1][0][2] = 0;
                poly2[1][1][0] = 0;
                poly2[1][1][1] = 2;
                poly2[1][1][2] = 1;

                vector<Modulus> mod{ 5, 3 };
                add_poly_coeffmod(poly1, poly2, 2, mod, poly1);

                ASSERT_EQ(2ULL, poly1[0][0][0]);
                ASSERT_EQ(0ULL, poly1[0][0][1]);
                ASSERT_EQ(3ULL, poly1[0][0][2]);
                ASSERT_EQ(2ULL, poly1[0][1][0]);
                ASSERT_EQ(2ULL, poly1[0][1][1]);
                ASSERT_EQ(2ULL, poly1[0][1][2]);
                ASSERT_EQ(4ULL, poly1[1][0][0]);
                ASSERT_EQ(3ULL, poly1[1][0][1]);
                ASSERT_EQ(0ULL, poly1[1][0][2]);
                ASSERT_EQ(1ULL, poly1[1][1][0]);
                ASSERT_EQ(1ULL, poly1[1][1][1]);
                ASSERT_EQ(1ULL, poly1[1][1][2]);
            }
        }

        TEST(PolyArithSmallMod, SubPolyCoeffMod)
        {
            MemoryPool &pool = *global_variables::global_memory_pool;
            {
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly1, 3, pool);
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly2, 3, pool);
                poly1[0] = 4;
                poly1[1] = 3;
                poly1[2] = 2;
                poly2[0] = 2;
                poly2[1] = 3;
                poly2[2] = 4;
                Modulus mod(5);
                sub_poly_coeffmod(poly1, poly2, 3, mod, poly1);
                ASSERT_EQ(2ULL, poly1[0]);
                ASSERT_EQ(0ULL, poly1[1]);
                ASSERT_EQ(3ULL, poly1[2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly1, 3, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly2, 3, 2, pool);
                poly1[0][0] = 1;
                poly1[0][1] = 3;
                poly1[0][2] = 4;
                poly1[1][0] = 0;
                poly1[1][1] = 1;
                poly1[1][2] = 2;

                poly2[0][0] = 1;
                poly2[0][1] = 2;
                poly2[0][2] = 4;
                poly2[1][0] = 2;
                poly2[1][1] = 1;
                poly2[1][2] = 0;

                vector<Modulus> mod{ 5, 3 };
                sub_poly_coeffmod(poly1, poly2, 2, mod, poly1);

                ASSERT_EQ(0ULL, poly1[0][0]);
                ASSERT_EQ(1ULL, poly1[0][1]);
                ASSERT_EQ(0ULL, poly1[0][2]);
                ASSERT_EQ(1ULL, poly1[1][0]);
                ASSERT_EQ(0ULL, poly1[1][1]);
                ASSERT_EQ(2ULL, poly1[1][2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly1, 2, 3, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly2, 2, 3, 2, pool);
                poly1[0][0][0] = 1;
                poly1[0][0][1] = 3;
                poly1[0][0][2] = 4;
                poly1[0][1][0] = 0;
                poly1[0][1][1] = 1;
                poly1[0][1][2] = 2;
                poly1[1][0][0] = 2;
                poly1[1][0][1] = 4;
                poly1[1][0][2] = 0;
                poly1[1][1][0] = 1;
                poly1[1][1][1] = 2;
                poly1[1][1][2] = 0;

                poly2[0][0][0] = 1;
                poly2[0][0][1] = 2;
                poly2[0][0][2] = 4;
                poly2[0][1][0] = 2;
                poly2[0][1][1] = 1;
                poly2[0][1][2] = 0;
                poly2[1][0][0] = 2;
                poly2[1][0][1] = 4;
                poly2[1][0][2] = 0;
                poly2[1][1][0] = 0;
                poly2[1][1][1] = 2;
                poly2[1][1][2] = 1;

                vector<Modulus> mod{ 5, 3 };
                sub_poly_coeffmod(poly1, poly2, 2, mod, poly1);

                ASSERT_EQ(0ULL, poly1[0][0][0]);
                ASSERT_EQ(1ULL, poly1[0][0][1]);
                ASSERT_EQ(0ULL, poly1[0][0][2]);
                ASSERT_EQ(1ULL, poly1[0][1][0]);
                ASSERT_EQ(0ULL, poly1[0][1][1]);
                ASSERT_EQ(2ULL, poly1[0][1][2]);
                ASSERT_EQ(0ULL, poly1[1][0][0]);
                ASSERT_EQ(0ULL, poly1[1][0][1]);
                ASSERT_EQ(0ULL, poly1[1][0][2]);
                ASSERT_EQ(1ULL, poly1[1][1][0]);
                ASSERT_EQ(0ULL, poly1[1][1][1]);
                ASSERT_EQ(2ULL, poly1[1][1][2]);
            }
        }

        TEST(PolyArithSmallMod, MultiplyPolyScalarCoeffMod)
        {
            MemoryPool &pool = *global_variables::global_memory_pool;
            {
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly, 3, pool);

                poly[0] = 1;
                poly[1] = 3;
                poly[2] = 4;

                uint64_t scalar = 3;
                Modulus mod(5);
                multiply_poly_scalar_coeffmod(poly, 3, scalar, mod, poly);
                ASSERT_EQ(3ULL, poly[0]);
                ASSERT_EQ(4ULL, poly[1]);
                ASSERT_EQ(2ULL, poly[2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly, 3, 2, pool);

                poly[0][0] = 1;
                poly[0][1] = 3;
                poly[0][2] = 4;
                poly[1][0] = 1;
                poly[1][1] = 0;
                poly[1][2] = 2;

                uint64_t scalar = 2;
                vector<Modulus> mod{ 5, 3 };
                multiply_poly_scalar_coeffmod(poly, 2, scalar, mod, poly);
                ASSERT_EQ(2ULL, poly[0][0]);
                ASSERT_EQ(1ULL, poly[0][1]);
                ASSERT_EQ(3ULL, poly[0][2]);
                ASSERT_EQ(2ULL, poly[1][0]);
                ASSERT_EQ(0ULL, poly[1][1]);
                ASSERT_EQ(1ULL, poly[1][2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly, 2, 3, 2, pool);

                poly[0][0][0] = 1;
                poly[0][0][1] = 3;
                poly[0][0][2] = 4;
                poly[0][1][0] = 1;
                poly[0][1][1] = 0;
                poly[0][1][2] = 2;
                poly[1][0][0] = 1;
                poly[1][0][1] = 3;
                poly[1][0][2] = 4;
                poly[1][1][0] = 1;
                poly[1][1][1] = 0;
                poly[1][1][2] = 2;

                uint64_t scalar = 2;
                vector<Modulus> mod{ 5, 3 };
                multiply_poly_scalar_coeffmod(poly, 2, scalar, mod, poly);
                ASSERT_EQ(2ULL, poly[0][0][0]);
                ASSERT_EQ(1ULL, poly[0][0][1]);
                ASSERT_EQ(3ULL, poly[0][0][2]);
                ASSERT_EQ(2ULL, poly[0][1][0]);
                ASSERT_EQ(0ULL, poly[0][1][1]);
                ASSERT_EQ(1ULL, poly[0][1][2]);
                ASSERT_EQ(2ULL, poly[1][0][0]);
                ASSERT_EQ(1ULL, poly[1][0][1]);
                ASSERT_EQ(3ULL, poly[1][0][2]);
                ASSERT_EQ(2ULL, poly[1][1][0]);
                ASSERT_EQ(0ULL, poly[1][1][1]);
                ASSERT_EQ(1ULL, poly[1][1][2]);
            }
        }

        TEST(PolyArithSmallMod, MultiplyPolyMonoCoeffMod)
        {
            MemoryPool &pool = *global_variables::global_memory_pool;
            {
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly, 4, pool);
                poly[0] = 1;
                poly[1] = 3;
                poly[2] = 4;
                poly[3] = 2;
                uint64_t mono_coeff = 3;
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(result, 4, pool);
                Modulus mod(5);

                size_t mono_exponent = 0;
                negacyclic_multiply_poly_mono_coeffmod(poly, 1, mono_coeff, mono_exponent, mod, result, pool);
                ASSERT_EQ(3ULL, result[0]);
                ASSERT_EQ(0ULL, result[1]);
                ASSERT_EQ(0ULL, result[2]);
                ASSERT_EQ(0ULL, result[3]);

                negacyclic_multiply_poly_mono_coeffmod(poly, 2, mono_coeff, mono_exponent, mod, result, pool);
                ASSERT_EQ(3ULL, result[0]);
                ASSERT_EQ(4ULL, result[1]);
                ASSERT_EQ(0ULL, result[2]);
                ASSERT_EQ(0ULL, result[3]);

                mono_exponent = 1;
                negacyclic_multiply_poly_mono_coeffmod(poly, 2, mono_coeff, mono_exponent, mod, result, pool);
                ASSERT_EQ(1ULL, result[0]);
                ASSERT_EQ(3ULL, result[1]);
                ASSERT_EQ(0ULL, result[2]);
                ASSERT_EQ(0ULL, result[3]);

                negacyclic_multiply_poly_mono_coeffmod(poly, 4, mono_coeff, mono_exponent, mod, result, pool);
                ASSERT_EQ(4ULL, result[0]);
                ASSERT_EQ(3ULL, result[1]);
                ASSERT_EQ(4ULL, result[2]);
                ASSERT_EQ(2ULL, result[3]);

                mono_coeff = 1;
                negacyclic_multiply_poly_mono_coeffmod(poly, 4, mono_coeff, mono_exponent, mod, result, pool);
                ASSERT_EQ(3ULL, result[0]);
                ASSERT_EQ(1ULL, result[1]);
                ASSERT_EQ(3ULL, result[2]);
                ASSERT_EQ(4ULL, result[3]);

                mono_coeff = 4;
                mono_exponent = 3;
                negacyclic_multiply_poly_mono_coeffmod(poly, 4, mono_coeff, mono_exponent, mod, result, pool);
                ASSERT_EQ(3ULL, result[0]);
                ASSERT_EQ(4ULL, result[1]);
                ASSERT_EQ(2ULL, result[2]);
                ASSERT_EQ(4ULL, result[3]);

                mono_coeff = 1;
                mono_exponent = 0;
                negacyclic_multiply_poly_mono_coeffmod(poly, 4, mono_coeff, mono_exponent, mod, result, pool);
                ASSERT_EQ(1ULL, result[0]);
                ASSERT_EQ(3ULL, result[1]);
                ASSERT_EQ(4ULL, result[2]);
                ASSERT_EQ(2ULL, result[3]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly, 4, 2, pool);
                poly[0][0] = 1;
                poly[0][1] = 3;
                poly[0][2] = 4;
                poly[0][3] = 2;
                poly[1][0] = 1;
                poly[1][1] = 3;
                poly[1][2] = 4;
                poly[1][3] = 2;

                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(result, 4, 2, pool);
                vector<Modulus> mod{ 5, 7 };

                uint64_t mono_coeff = 4;
                size_t mono_exponent = 2;
                negacyclic_multiply_poly_mono_coeffmod(poly, 2, mono_coeff, mono_exponent, mod, result, pool);

                ASSERT_EQ(4ULL, result[0][0]);
                ASSERT_EQ(2ULL, result[0][1]);
                ASSERT_EQ(4ULL, result[0][2]);
                ASSERT_EQ(2ULL, result[0][3]);
                ASSERT_EQ(5ULL, result[1][0]);
                ASSERT_EQ(6ULL, result[1][1]);
                ASSERT_EQ(4ULL, result[1][2]);
                ASSERT_EQ(5ULL, result[1][3]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly, 2, 4, 2, pool);
                poly[0][0][0] = 1;
                poly[0][0][1] = 3;
                poly[0][0][2] = 4;
                poly[0][0][3] = 2;
                poly[0][1][0] = 1;
                poly[0][1][1] = 3;
                poly[0][1][2] = 4;
                poly[0][1][3] = 2;
                poly[1][0][0] = 1;
                poly[1][0][1] = 3;
                poly[1][0][2] = 4;
                poly[1][0][3] = 2;
                poly[1][1][0] = 1;
                poly[1][1][1] = 3;
                poly[1][1][2] = 4;
                poly[1][1][3] = 2;

                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(result, 2, 4, 2, pool);
                vector<Modulus> mod{ 5, 7 };

                uint64_t mono_coeff = 4;
                size_t mono_exponent = 2;
                negacyclic_multiply_poly_mono_coeffmod(poly, 2, mono_coeff, mono_exponent, mod, result, pool);

                ASSERT_EQ(4ULL, result[0][0][0]);
                ASSERT_EQ(2ULL, result[0][0][1]);
                ASSERT_EQ(4ULL, result[0][0][2]);
                ASSERT_EQ(2ULL, result[0][0][3]);
                ASSERT_EQ(5ULL, result[0][1][0]);
                ASSERT_EQ(6ULL, result[0][1][1]);
                ASSERT_EQ(4ULL, result[0][1][2]);
                ASSERT_EQ(5ULL, result[0][1][3]);
                ASSERT_EQ(4ULL, result[1][0][0]);
                ASSERT_EQ(2ULL, result[1][0][1]);
                ASSERT_EQ(4ULL, result[1][0][2]);
                ASSERT_EQ(2ULL, result[1][0][3]);
                ASSERT_EQ(5ULL, result[1][1][0]);
                ASSERT_EQ(6ULL, result[1][1][1]);
                ASSERT_EQ(4ULL, result[1][1][2]);
                ASSERT_EQ(5ULL, result[1][1][3]);
            }
        }

        TEST(PolyArithSmallMod, DyadicProductCoeffMod)
        {
            MemoryPool &pool = *global_variables::global_memory_pool;
            {
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly1, 3, pool);
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly2, 3, pool);
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(result, 3, pool);
                Modulus mod(13);

                poly1[0] = 1;
                poly1[1] = 1;
                poly1[2] = 1;
                poly2[0] = 2;
                poly2[1] = 3;
                poly2[2] = 4;

                dyadic_product_coeffmod(poly1, poly2, 3, mod, result);
                ASSERT_EQ(2ULL, result[0]);
                ASSERT_EQ(3ULL, result[1]);
                ASSERT_EQ(4ULL, result[2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly1, 3, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly2, 3, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(result, 3, 2, pool);
                vector<Modulus> mod{ 13, 7 };

                poly1[0][0] = 1;
                poly1[0][1] = 2;
                poly1[0][2] = 1;
                poly1[1][0] = 2;
                poly1[1][1] = 1;
                poly1[1][2] = 2;

                poly2[0][0] = 2;
                poly2[0][1] = 3;
                poly2[0][2] = 4;
                poly2[1][0] = 2;
                poly2[1][1] = 3;
                poly2[1][2] = 4;

                dyadic_product_coeffmod(poly1, poly2, 2, mod, result);
                ASSERT_EQ(2ULL, result[0][0]);
                ASSERT_EQ(6ULL, result[0][1]);
                ASSERT_EQ(4ULL, result[0][2]);
                ASSERT_EQ(4ULL, result[1][0]);
                ASSERT_EQ(3ULL, result[1][1]);
                ASSERT_EQ(1ULL, result[1][2]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly1, 2, 3, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly2, 2, 3, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(result, 2, 3, 2, pool);
                vector<Modulus> mod{ 13, 7 };

                poly1[0][0][0] = 1;
                poly1[0][0][1] = 2;
                poly1[0][0][2] = 1;
                poly1[0][1][0] = 2;
                poly1[0][1][1] = 1;
                poly1[0][1][2] = 2;
                poly1[1][0][0] = 1;
                poly1[1][0][1] = 2;
                poly1[1][0][2] = 1;
                poly1[1][1][0] = 2;
                poly1[1][1][1] = 1;
                poly1[1][1][2] = 2;

                poly2[0][0][0] = 2;
                poly2[0][0][1] = 3;
                poly2[0][0][2] = 4;
                poly2[0][1][0] = 2;
                poly2[0][1][1] = 3;
                poly2[0][1][2] = 4;
                poly2[1][0][0] = 2;
                poly2[1][0][1] = 3;
                poly2[1][0][2] = 4;
                poly2[1][1][0] = 2;
                poly2[1][1][1] = 3;
                poly2[1][1][2] = 4;

                dyadic_product_coeffmod(poly1, poly2, 2, mod, result);
                ASSERT_EQ(2ULL, result[0][0][0]);
                ASSERT_EQ(6ULL, result[0][0][1]);
                ASSERT_EQ(4ULL, result[0][0][2]);
                ASSERT_EQ(4ULL, result[0][1][0]);
                ASSERT_EQ(3ULL, result[0][1][1]);
                ASSERT_EQ(1ULL, result[0][1][2]);
                ASSERT_EQ(2ULL, result[1][0][0]);
                ASSERT_EQ(6ULL, result[1][0][1]);
                ASSERT_EQ(4ULL, result[1][0][2]);
                ASSERT_EQ(4ULL, result[1][1][0]);
                ASSERT_EQ(3ULL, result[1][1][1]);
                ASSERT_EQ(1ULL, result[1][1][2]);
            }
        }

        TEST(PolyArithSmallMod, PolyInftyNormCoeffMod)
        {
            MemoryPool &pool = *global_variables::global_memory_pool;
            SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly, 4, pool);
            Modulus mod(10);

            poly[0] = 0;
            poly[1] = 1;
            poly[2] = 2;
            poly[3] = 3;
            ASSERT_EQ(0x3ULL, poly_infty_norm_coeffmod(poly, 4, mod));

            poly[0] = 0;
            poly[1] = 1;
            poly[2] = 2;
            poly[3] = 8;
            ASSERT_EQ(0x2ULL, poly_infty_norm_coeffmod(poly, 4, mod));
        }

        TEST(PolyArithSmallMod, NegacyclicShiftPolyCoeffMod)
        {
            MemoryPool &pool = *global_variables::global_memory_pool;
            {
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(poly, 4, pool);
                SEAL_ALLOCATE_ZERO_GET_COEFF_ITER(result, 4, pool);

                Modulus mod(10);

                negacyclic_shift_poly_coeffmod(poly, 4, 0, mod, result);
                ASSERT_EQ(0ULL, result[0]);
                ASSERT_EQ(0ULL, result[1]);
                ASSERT_EQ(0ULL, result[2]);
                ASSERT_EQ(0ULL, result[3]);
                negacyclic_shift_poly_coeffmod(poly, 4, 1, mod, result);
                ASSERT_EQ(0ULL, result[0]);
                ASSERT_EQ(0ULL, result[1]);
                ASSERT_EQ(0ULL, result[2]);
                ASSERT_EQ(0ULL, result[3]);
                negacyclic_shift_poly_coeffmod(poly, 4, 2, mod, result);
                ASSERT_EQ(0ULL, result[0]);
                ASSERT_EQ(0ULL, result[1]);
                ASSERT_EQ(0ULL, result[2]);
                ASSERT_EQ(0ULL, result[3]);
                negacyclic_shift_poly_coeffmod(poly, 4, 3, mod, result);
                ASSERT_EQ(0ULL, result[0]);
                ASSERT_EQ(0ULL, result[1]);
                ASSERT_EQ(0ULL, result[2]);
                ASSERT_EQ(0ULL, result[3]);

                poly[0] = 1;
                poly[1] = 2;
                poly[2] = 3;
                poly[3] = 4;
                negacyclic_shift_poly_coeffmod(poly, 4, 0, mod, result);
                ASSERT_EQ(1ULL, result[0]);
                ASSERT_EQ(2ULL, result[1]);
                ASSERT_EQ(3ULL, result[2]);
                ASSERT_EQ(4ULL, result[3]);
                negacyclic_shift_poly_coeffmod(poly, 4, 1, mod, result);
                ASSERT_EQ(6ULL, result[0]);
                ASSERT_EQ(1ULL, result[1]);
                ASSERT_EQ(2ULL, result[2]);
                ASSERT_EQ(3ULL, result[3]);
                negacyclic_shift_poly_coeffmod(poly, 4, 2, mod, result);
                ASSERT_EQ(7ULL, result[0]);
                ASSERT_EQ(6ULL, result[1]);
                ASSERT_EQ(1ULL, result[2]);
                ASSERT_EQ(2ULL, result[3]);
                negacyclic_shift_poly_coeffmod(poly, 4, 3, mod, result);
                ASSERT_EQ(8ULL, result[0]);
                ASSERT_EQ(7ULL, result[1]);
                ASSERT_EQ(6ULL, result[2]);
                ASSERT_EQ(1ULL, result[3]);

                poly[0] = 1;
                poly[1] = 2;
                poly[2] = 3;
                poly[3] = 4;
                negacyclic_shift_poly_coeffmod(poly, 2, 1, mod, result);
                negacyclic_shift_poly_coeffmod(poly + 2, 2, 1, mod, result + 2);
                ASSERT_EQ(8ULL, result[0]);
                ASSERT_EQ(1ULL, result[1]);
                ASSERT_EQ(6ULL, result[2]);
                ASSERT_EQ(3ULL, result[3]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(poly, 4, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_RNS_ITER(result, 4, 2, pool);

                vector<Modulus> mod{ 10, 11 };

                poly[0][0] = 1;
                poly[0][1] = 2;
                poly[0][2] = 3;
                poly[0][3] = 4;
                poly[1][0] = 1;
                poly[1][1] = 2;
                poly[1][2] = 3;
                poly[1][3] = 4;

                negacyclic_shift_poly_coeffmod(poly, 2, 0, mod, result);
                ASSERT_EQ(1ULL, result[0][0]);
                ASSERT_EQ(2ULL, result[0][1]);
                ASSERT_EQ(3ULL, result[0][2]);
                ASSERT_EQ(4ULL, result[0][3]);
                ASSERT_EQ(1ULL, result[1][0]);
                ASSERT_EQ(2ULL, result[1][1]);
                ASSERT_EQ(3ULL, result[1][2]);
                ASSERT_EQ(4ULL, result[1][3]);

                negacyclic_shift_poly_coeffmod(poly, 2, 1, mod, result);
                ASSERT_EQ(6ULL, result[0][0]);
                ASSERT_EQ(1ULL, result[0][1]);
                ASSERT_EQ(2ULL, result[0][2]);
                ASSERT_EQ(3ULL, result[0][3]);
                ASSERT_EQ(7ULL, result[1][0]);
                ASSERT_EQ(1ULL, result[1][1]);
                ASSERT_EQ(2ULL, result[1][2]);
                ASSERT_EQ(3ULL, result[1][3]);

                negacyclic_shift_poly_coeffmod(poly, 2, 2, mod, result);
                ASSERT_EQ(7ULL, result[0][0]);
                ASSERT_EQ(6ULL, result[0][1]);
                ASSERT_EQ(1ULL, result[0][2]);
                ASSERT_EQ(2ULL, result[0][3]);
                ASSERT_EQ(8ULL, result[1][0]);
                ASSERT_EQ(7ULL, result[1][1]);
                ASSERT_EQ(1ULL, result[1][2]);
                ASSERT_EQ(2ULL, result[1][3]);

                negacyclic_shift_poly_coeffmod(poly, 2, 3, mod, result);
                ASSERT_EQ(8ULL, result[0][0]);
                ASSERT_EQ(7ULL, result[0][1]);
                ASSERT_EQ(6ULL, result[0][2]);
                ASSERT_EQ(1ULL, result[0][3]);
                ASSERT_EQ(9ULL, result[1][0]);
                ASSERT_EQ(8ULL, result[1][1]);
                ASSERT_EQ(7ULL, result[1][2]);
                ASSERT_EQ(1ULL, result[1][3]);
            }
            {
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(poly, 2, 4, 2, pool);
                SEAL_ALLOCATE_ZERO_GET_POLY_ITER(result, 2, 4, 2, pool);

                vector<Modulus> mod{ 10, 11 };

                poly[0][0][0] = 1;
                poly[0][0][1] = 2;
                poly[0][0][2] = 3;
                poly[0][0][3] = 4;
                poly[0][1][0] = 1;
                poly[0][1][1] = 2;
                poly[0][1][2] = 3;
                poly[0][1][3] = 4;

                poly[1][0][0] = 1;
                poly[1][0][1] = 2;
                poly[1][0][2] = 3;
                poly[1][0][3] = 4;
                poly[1][1][0] = 1;
                poly[1][1][1] = 2;
                poly[1][1][2] = 3;
                poly[1][1][3] = 4;

                negacyclic_shift_poly_coeffmod(poly, 2, 0, mod, result);
                ASSERT_EQ(1ULL, result[0][0][0]);
                ASSERT_EQ(2ULL, result[0][0][1]);
                ASSERT_EQ(3ULL, result[0][0][2]);
                ASSERT_EQ(4ULL, result[0][0][3]);
                ASSERT_EQ(1ULL, result[0][1][0]);
                ASSERT_EQ(2ULL, result[0][1][1]);
                ASSERT_EQ(3ULL, result[0][1][2]);
                ASSERT_EQ(4ULL, result[0][1][3]);

                ASSERT_EQ(1ULL, result[1][0][0]);
                ASSERT_EQ(2ULL, result[1][0][1]);
                ASSERT_EQ(3ULL, result[1][0][2]);
                ASSERT_EQ(4ULL, result[1][0][3]);
                ASSERT_EQ(1ULL, result[1][1][0]);
                ASSERT_EQ(2ULL, result[1][1][1]);
                ASSERT_EQ(3ULL, result[1][1][2]);
                ASSERT_EQ(4ULL, result[1][1][3]);

                negacyclic_shift_poly_coeffmod(poly, 2, 1, mod, result);
                ASSERT_EQ(6ULL, result[0][0][0]);
                ASSERT_EQ(1ULL, result[0][0][1]);
                ASSERT_EQ(2ULL, result[0][0][2]);
                ASSERT_EQ(3ULL, result[0][0][3]);
                ASSERT_EQ(7ULL, result[0][1][0]);
                ASSERT_EQ(1ULL, result[0][1][1]);
                ASSERT_EQ(2ULL, result[0][1][2]);
                ASSERT_EQ(3ULL, result[0][1][3]);

                ASSERT_EQ(6ULL, result[1][0][0]);
                ASSERT_EQ(1ULL, result[1][0][1]);
                ASSERT_EQ(2ULL, result[1][0][2]);
                ASSERT_EQ(3ULL, result[1][0][3]);
                ASSERT_EQ(7ULL, result[1][1][0]);
                ASSERT_EQ(1ULL, result[1][1][1]);
                ASSERT_EQ(2ULL, result[1][1][2]);
                ASSERT_EQ(3ULL, result[1][1][3]);

                negacyclic_shift_poly_coeffmod(poly, 2, 2, mod, result);
                ASSERT_EQ(7ULL, result[0][0][0]);
                ASSERT_EQ(6ULL, result[0][0][1]);
                ASSERT_EQ(1ULL, result[0][0][2]);
                ASSERT_EQ(2ULL, result[0][0][3]);
                ASSERT_EQ(8ULL, result[0][1][0]);
                ASSERT_EQ(7ULL, result[0][1][1]);
                ASSERT_EQ(1ULL, result[0][1][2]);
                ASSERT_EQ(2ULL, result[0][1][3]);

                ASSERT_EQ(7ULL, result[1][0][0]);
                ASSERT_EQ(6ULL, result[1][0][1]);
                ASSERT_EQ(1ULL, result[1][0][2]);
                ASSERT_EQ(2ULL, result[1][0][3]);
                ASSERT_EQ(8ULL, result[1][1][0]);
                ASSERT_EQ(7ULL, result[1][1][1]);
                ASSERT_EQ(1ULL, result[1][1][2]);
                ASSERT_EQ(2ULL, result[1][1][3]);

                negacyclic_shift_poly_coeffmod(poly, 2, 3, mod, result);
                ASSERT_EQ(8ULL, result[0][0][0]);
                ASSERT_EQ(7ULL, result[0][0][1]);
                ASSERT_EQ(6ULL, result[0][0][2]);
                ASSERT_EQ(1ULL, result[0][0][3]);
                ASSERT_EQ(9ULL, result[0][1][0]);
                ASSERT_EQ(8ULL, result[0][1][1]);
                ASSERT_EQ(7ULL, result[0][1][2]);
                ASSERT_EQ(1ULL, result[0][1][3]);

                ASSERT_EQ(8ULL, result[1][0][0]);
                ASSERT_EQ(7ULL, result[1][0][1]);
                ASSERT_EQ(6ULL, result[1][0][2]);
                ASSERT_EQ(1ULL, result[1][0][3]);
                ASSERT_EQ(9ULL, result[1][1][0]);
                ASSERT_EQ(8ULL, result[1][1][1]);
                ASSERT_EQ(7ULL, result[1][1][2]);
                ASSERT_EQ(1ULL, result[1][1][3]);
            }
        }

        namespace
        {
            vector<Modulus> kernel_test_moduli()
            {
                return { Modulus(2),
                         Modulus(3),
                         Modulus(4),
                         Modulus(65537),
                         Modulus(uint64_t(1) << 32),
                         Modulus(0xffffffffffc0001ULL),
                         Modulus(0x1fffffffffe00001ULL),
                         Modulus((uint64_t(1) << 61) - 1) };
            }

            // The dyadic products need at least one coefficient; the other functions also accept none
            const vector<size_t> kernel_test_sizes{ 1, 2, 7, 64, 1001 };
            const vector<size_t> kernel_test_sizes_with_zero{ 0, 1, 2, 7, 64, 1001 };

            // Bound on unreduced operands
            uint64_t lazy_operand_bound(const Modulus &modulus)
            {
#ifdef SEAL_USE_INTEL_HEXL
                return modulus.value() << 2;
#else
                (void)modulus;
                return 0;
#endif
            }

            // Extreme and random values less than bound, or any if bound is zero
            vector<uint64_t> kernel_test_operand(size_t n, uint64_t bound, mt19937_64 &rng)
            {
                vector<uint64_t> values(n);
                for (size_t i = 0; i < n; i++)
                {
                    uint64_t x = (i % 4 == 0) ? ~uint64_t(0) : (i % 4 == 1 ? 0 : rng());
                    values[i] = bound ? (i % 4 == 0 ? bound - 1 : x % bound) : x;
                }
                return values;
            }

            uint64_t reference_multiply_mod(uint64_t x, uint64_t y, const Modulus &modulus)
            {
                unsigned long long z[2];
                multiply_uint64(x, y, z);
                return barrett_reduce_128(z, modulus);
            }
        } // namespace

        TEST(PolyArithSmallMod, ModuloPolyCoeffsRandom)
        {
            mt19937_64 rng(31337);
            for (const Modulus &modulus : kernel_test_moduli())
            {
                for (size_t n : kernel_test_sizes_with_zero)
                {
                    vector<uint64_t> a = kernel_test_operand(n, 0, rng), out(n);
                    modulo_poly_coeffs(a.data(), n, modulus, out.data());
                    for (size_t i = 0; i < n; i++)
                    {
                        ASSERT_EQ(a[i] % modulus.value(), out[i]);
                    }

                    modulo_poly_coeffs(a.data(), n, modulus, a.data());
                    ASSERT_EQ(out, a);
                }
            }
        }

        TEST(PolyArithSmallMod, AddSubPolyScalarCoeffModRandom)
        {
            mt19937_64 rng(31339);
            for (const Modulus &modulus : kernel_test_moduli())
            {
                uint64_t p = modulus.value();
                for (size_t n : kernel_test_sizes_with_zero)
                {
                    vector<uint64_t> a = kernel_test_operand(n, p, rng), sum(n), diff(n);
                    for (uint64_t scalar : { uint64_t(0), uint64_t(1), p - 1, uint64_t(rng()) % p })
                    {
                        add_poly_scalar_coeffmod(a.data(), n, scalar, modulus, sum.data());
                        sub_poly_scalar_coeffmod(a.data(), n, scalar, modulus, diff.data());
                        for (size_t i = 0; i < n; i++)
                        {
                            ASSERT_EQ((a[i] + scalar) % p, sum[i]);
                            ASSERT_EQ((a[i] + p - scalar) % p, diff[i]);
                        }

                        vector<uint64_t> in_place = a;
                        add_poly_scalar_coeffmod(in_place.data(), n, scalar, modulus, in_place.data());
                        ASSERT_EQ(sum, in_place);
                        in_place = a;
                        sub_poly_scalar_coeffmod(in_place.data(), n, scalar, modulus, in_place.data());
                        ASSERT_EQ(diff, in_place);
                    }
                }
            }
        }

        TEST(PolyArithSmallMod, AddSubNegatePolyCoeffModRandom)
        {
            // Every length up to 70 covers every remainder of the vector loops
            vector<size_t> sizes;
            for (size_t n = 0; n <= 70; n++)
            {
                sizes.push_back(n);
            }
            sizes.push_back(1001);

            mt19937_64 rng(31340);
            for (const Modulus &modulus : kernel_test_moduli())
            {
                const uint64_t p = modulus.value();
                for (size_t n : sizes)
                {
                    const vector<uint64_t> a = kernel_test_operand(n, p, rng);
                    vector<uint64_t> b = kernel_test_operand(n, p, rng);
                    for (size_t i = 0; i < n; i += 3)
                    {
                        // Sums equal to p, and equal operands
                        b[i] = (i % 2) ? (p - a[i]) % p : a[i];
                    }

                    vector<uint64_t> sum(n), diff(n), neg(n);
                    add_poly_coeffmod(a.data(), b.data(), n, modulus, sum.data());
                    sub_poly_coeffmod(a.data(), b.data(), n, modulus, diff.data());
                    negate_poly_coeffmod(a.data(), n, modulus, neg.data());
                    for (size_t i = 0; i < n; i++)
                    {
                        ASSERT_EQ((a[i] + b[i]) % p, sum[i]);
                        ASSERT_EQ((a[i] + p - b[i]) % p, diff[i]);
                        ASSERT_EQ((p - a[i]) % p, neg[i]);
                    }

                    // The result may be either operand
                    vector<uint64_t> in_place = a;
                    add_poly_coeffmod(in_place.data(), b.data(), n, modulus, in_place.data());
                    ASSERT_EQ(sum, in_place);
                    in_place = b;
                    add_poly_coeffmod(a.data(), in_place.data(), n, modulus, in_place.data());
                    ASSERT_EQ(sum, in_place);
                    in_place = a;
                    sub_poly_coeffmod(in_place.data(), b.data(), n, modulus, in_place.data());
                    ASSERT_EQ(diff, in_place);
                    in_place = b;
                    sub_poly_coeffmod(a.data(), in_place.data(), n, modulus, in_place.data());
                    ASSERT_EQ(diff, in_place);
                    in_place = a;
                    negate_poly_coeffmod(in_place.data(), n, modulus, in_place.data());
                    ASSERT_EQ(neg, in_place);
                }
            }
        }

        TEST(PolyArithSmallMod, MultiplyPolyScalarCoeffModRandom)
        {
            mt19937_64 rng(31338);
            for (const Modulus &modulus : kernel_test_moduli())
            {
                uint64_t p = modulus.value();
                for (size_t n : kernel_test_sizes_with_zero)
                {
                    vector<uint64_t> a = kernel_test_operand(n, lazy_operand_bound(modulus), rng), out(n);
                    for (uint64_t scalar : { uint64_t(0), uint64_t(1), p - 1, ~uint64_t(0), uint64_t(rng()) })
                    {
                        multiply_poly_scalar_coeffmod(a.data(), n, scalar, modulus, out.data());
                        for (size_t i = 0; i < n; i++)
                        {
                            ASSERT_EQ(reference_multiply_mod(a[i], scalar % p, modulus), out[i]);
                        }

                        vector<uint64_t> in_place = a;
                        multiply_poly_scalar_coeffmod(in_place.data(), n, scalar, modulus, in_place.data());
                        ASSERT_EQ(out, in_place);
                    }
                }
            }
        }

        TEST(PolyArithSmallMod, DyadicProductCoeffModRandom)
        {
            mt19937_64 rng(31339);
            for (const Modulus &modulus : kernel_test_moduli())
            {
                for (size_t n : kernel_test_sizes)
                {
                    vector<uint64_t> a = kernel_test_operand(n, lazy_operand_bound(modulus), rng);
                    vector<uint64_t> b = kernel_test_operand(n, lazy_operand_bound(modulus), rng);
                    vector<uint64_t> ref(n), out(n);
                    for (size_t i = 0; i < n; i++)
                    {
                        ref[i] = reference_multiply_mod(a[i], b[i], modulus);
                    }

                    dyadic_product_coeffmod(a.data(), b.data(), n, modulus, out.data());
                    ASSERT_EQ(ref, out);

                    // The result may alias either operand
                    out = a;
                    dyadic_product_coeffmod(out.data(), b.data(), n, modulus, out.data());
                    ASSERT_EQ(ref, out);
                    out = b;
                    dyadic_product_coeffmod(a.data(), out.data(), n, modulus, out.data());
                    ASSERT_EQ(ref, out);
                }
            }
        }

        TEST(PolyArithSmallMod, DyadicProductAddCoeffMod)
        {
            mt19937_64 rng(31340);
            for (const Modulus &modulus : kernel_test_moduli())
            {
                uint64_t p = modulus.value();
                for (size_t n : kernel_test_sizes)
                {
                    vector<uint64_t> a = kernel_test_operand(n, lazy_operand_bound(modulus), rng);
                    vector<uint64_t> b = kernel_test_operand(n, p, rng);
                    vector<uint64_t> c = kernel_test_operand(n, p, rng);
                    vector<uint64_t> ref(n), out(n);
                    for (size_t i = 0; i < n; i++)
                    {
                        ref[i] = (reference_multiply_mod(a[i], b[i], modulus) + c[i]) % p;
                    }

                    dyadic_product_add_coeffmod(a.data(), b.data(), c.data(), n, modulus, out.data());
                    ASSERT_EQ(ref, out);

                    // The result may alias operand1 or operand2
                    out = a;
                    dyadic_product_add_coeffmod(out.data(), b.data(), c.data(), n, modulus, out.data());
                    ASSERT_EQ(ref, out);
                    out = b;
                    dyadic_product_add_coeffmod(a.data(), out.data(), c.data(), n, modulus, out.data());
                    ASSERT_EQ(ref, out);
                }
            }
#ifdef SEAL_DEBUG
            // operand2 and addend must be reduced
            Modulus modulus(65537);
            vector<uint64_t> a{ 1, 2 }, b{ 3, 4 }, c{ 5, 6 }, out(2);
            ASSERT_NO_THROW(dyadic_product_add_coeffmod(a.data(), b.data(), c.data(), 2, modulus, out.data()));

            b[1] = modulus.value();
            ASSERT_THROW(
                dyadic_product_add_coeffmod(a.data(), b.data(), c.data(), 2, modulus, out.data()), invalid_argument);

            b[1] = 4;
            c[0] = modulus.value();
            ASSERT_THROW(
                dyadic_product_add_coeffmod(a.data(), b.data(), c.data(), 2, modulus, out.data()), invalid_argument);
#endif
        }

        TEST(PolyArithSmallMod, DyadicProductSharedCoeffMod)
        {
            mt19937_64 rng(31341);
            for (const Modulus &modulus : kernel_test_moduli())
            {
                uint64_t p = modulus.value();
                for (size_t n : kernel_test_sizes)
                {
                    vector<uint64_t> a1 = kernel_test_operand(n, lazy_operand_bound(modulus), rng);
                    vector<uint64_t> a2 = kernel_test_operand(n, lazy_operand_bound(modulus), rng);
                    vector<uint64_t> b = kernel_test_operand(n, p, rng);
                    vector<uint64_t> ref1(n), ref2(n), out1(n), out2(n);
                    for (size_t i = 0; i < n; i++)
                    {
                        ref1[i] = reference_multiply_mod(a1[i], b[i], modulus);
                        ref2[i] = reference_multiply_mod(a2[i], b[i], modulus);
                    }

                    dyadic_product_shared_coeffmod(
                        a1.data(), a2.data(), b.data(), n, modulus, out1.data(), out2.data());
                    ASSERT_EQ(ref1, out1);
                    ASSERT_EQ(ref2, out2);

                    // result1 may alias operand1, and result2 operand2
                    out1 = a1;
                    out2 = a2;
                    dyadic_product_shared_coeffmod(
                        out1.data(), out2.data(), b.data(), n, modulus, out1.data(), out2.data());
                    ASSERT_EQ(ref1, out1);
                    ASSERT_EQ(ref2, out2);
                }
            }
#ifdef SEAL_DEBUG
            // shared must be reduced
            Modulus modulus(65537);
            vector<uint64_t> a1{ 1, 2 }, a2{ 3, 4 }, b{ 5, modulus.value() }, out1(2), out2(2);
            ASSERT_THROW(
                dyadic_product_shared_coeffmod(a1.data(), a2.data(), b.data(), 2, modulus, out1.data(), out2.data()),
                invalid_argument);
#endif
        }

#ifdef SEAL_USE_WASM_KERNELS
#ifdef SEAL_DEBUG
        TEST(PolyArithSmallMod, SquareSize2RejectsInvalidInputs)
        {
            constexpr size_t n = 4;
            const array<Modulus, 2> moduli{ Modulus(17), Modulus(257) };
            array<uint64_t, 3 * n * 2> coefficients;
            coefficients.fill(3);
            const auto original = coefficients;
            PolyIter encrypted(coefficients.data(), n, moduli.size());

            ASSERT_THROW(square_size2_coeffmod(PolyIter(), 2, moduli.data()), invalid_argument);
            ASSERT_THROW(square_size2_coeffmod(encrypted, 2, ConstModulusIter()), invalid_argument);
            ASSERT_THROW(square_size2_coeffmod(encrypted, 0, moduli.data()), invalid_argument);
            ASSERT_THROW(
                square_size2_coeffmod(PolyIter(coefficients.data(), 0, 2), 2, moduli.data()), invalid_argument);
            ASSERT_THROW(square_size2_coeffmod(encrypted, 1, moduli.data()), invalid_argument);

            // Validate every modulus before squaring any component.
            const array<Modulus, 2> invalid_moduli{ moduli[0], Modulus() };
            ASSERT_THROW(square_size2_coeffmod(encrypted, 2, invalid_moduli.data()), invalid_argument);
            ASSERT_EQ(original, coefficients);

            square_size2_coeffmod(encrypted, 2, moduli.data());
            for (size_t i = 0; i < 2 * n; ++i)
            {
                ASSERT_EQ(9ULL, coefficients[i]);
                ASSERT_EQ(18ULL % moduli[i / n].value(), coefficients[2 * n + i]);
                ASSERT_EQ(9ULL, coefficients[4 * n + i]);
            }
        }

        TEST(PolyArithSmallMod, TensorProductRejectsInvalidInputs)
        {
            constexpr size_t n = 4;
            const array<Modulus, 2> moduli{ Modulus(17), Modulus(257) };
            array<uint64_t, 2 * n * 2> left{}, right{};
            array<uint64_t, 3 * n * 2> output;
            output.fill(7);
            const auto original = output;
            ConstPolyIter operand1(left.data(), n, 2), operand2(right.data(), n, 2);
            PolyIter result(output.data(), n, 2);
            auto pool = MemoryManager::GetPool();
            auto product = [&](ConstPolyIter a, size_t size1, ConstPolyIter b, size_t size2,
                               size_t modulus_count, ConstModulusIter modulus, PolyIter destination) {
                tensor_product_coeffmod(a, size1, b, size2, modulus_count, modulus, destination, pool);
            };

            ASSERT_THROW(product(ConstPolyIter(), 2, operand2, 2, 2, moduli.data(), result), invalid_argument);
            ASSERT_THROW(product(operand1, 2, ConstPolyIter(), 2, 2, moduli.data(), result), invalid_argument);
            ASSERT_THROW(product(operand1, 2, operand2, 2, 2, ConstModulusIter(), result), invalid_argument);
            ASSERT_THROW(product(operand1, 2, operand2, 2, 2, moduli.data(), PolyIter()), invalid_argument);
            ASSERT_THROW(product(operand1, 0, operand2, 2, 2, moduli.data(), result), invalid_argument);
            ASSERT_THROW(product(operand1, 2, operand2, 0, 2, moduli.data(), result), invalid_argument);
            ASSERT_THROW(product(operand1, 2, operand2, 2, 0, moduli.data(), result), invalid_argument);
            ASSERT_THROW(
                product(operand1, 2, operand2, 2, 2, moduli.data(), PolyIter(output.data(), 0, 2)), invalid_argument);
            ASSERT_THROW(
                product(ConstPolyIter(left.data(), n / 2, 2), 2, operand2, 2, 2, moduli.data(), result),
                invalid_argument);
            ASSERT_THROW(
                product(operand1, 2, ConstPolyIter(right.data(), n, 1), 2, 2, moduli.data(), result),
                invalid_argument);
            ASSERT_THROW(product(operand1, 2, operand2, 2, 1, moduli.data(), result), invalid_argument);

            const array<Modulus, 2> invalid_moduli{ moduli[0], Modulus() };
            ASSERT_THROW(product(operand1, 2, operand2, 2, 2, invalid_moduli.data(), result), invalid_argument);
            ASSERT_EQ(original, output);
        }

        TEST(PolyArithSmallMod, TensorProductSize2RejectsInvalidInputs)
        {
            constexpr size_t n = 4;
            const Modulus modulus(17);
            array<uint64_t, n> a0{}, a1{}, b0{}, b1{}, r0{}, r1{}, r2{};
            const array<const uint64_t *, 4> inputs{ a0.data(), a1.data(), b0.data(), b1.data() };
            const array<uint64_t *, 3> outputs{ r0.data(), r1.data(), r2.data() };
            for (size_t i = 0; i < inputs.size(); ++i)
            {
                auto invalid = inputs;
                invalid[i] = nullptr;
                ASSERT_THROW(
                    tensor_product_size2_coeffmod(
                        invalid[0], invalid[1], invalid[2], invalid[3], n, modulus, r0.data(), r1.data(), r2.data()),
                    invalid_argument);
            }
            for (size_t i = 0; i < outputs.size(); ++i)
            {
                auto invalid = outputs;
                invalid[i] = nullptr;
                ASSERT_THROW(
                    tensor_product_size2_coeffmod(
                        a0.data(), a1.data(), b0.data(), b1.data(), n, modulus, invalid[0], invalid[1], invalid[2]),
                    invalid_argument);
            }
            ASSERT_THROW(
                tensor_product_size2_coeffmod(
                    a0.data(), a1.data(), b0.data(), b1.data(), 0, modulus, r0.data(), r1.data(), r2.data()),
                invalid_argument);
            ASSERT_THROW(
                tensor_product_size2_coeffmod(
                    a0.data(), a1.data(), b0.data(), b1.data(), n, Modulus(), r0.data(), r1.data(), r2.data()),
                invalid_argument);
        }
#endif

        TEST(PolyArithSmallMod, TensorProductComponentsAndAliasing)
        {
            mt19937_64 rng(31344);
            auto pool = MemoryManager::GetPool();
            const vector<vector<Modulus>> modulus_sets{ { Modulus(2), Modulus(3), Modulus(4) },
                                                        { Modulus(65537), Modulus(uint64_t(1) << 32) },
                                                        { Modulus(0xffffffffffc0001ULL), Modulus(0x1fffffffffe00001ULL),
                                                          Modulus((uint64_t(1) << 61) - 1) } };
            const vector<pair<size_t, size_t>> sizes{ { 1, 1 }, { 1, 3 }, { 2, 2 }, { 3, 2 },  { 2, 3 }, { 3, 3 },
                                                      { 4, 5 }, { 8, 8 }, { 8, 9 }, { 15, 2 }, { 2, 15 } };
            for (const auto &moduli : modulus_sets)
            {
                const size_t modulus_count = moduli.size();
                for (size_t n : { size_t(1), size_t(7), size_t(257) })
                {
                    const size_t stride = n * modulus_count;
                    for (const auto &size : sizes)
                    {
                        const size_t size1 = size.first, size2 = size.second, result_size = size1 + size2 - 1;
                        vector<uint64_t> a(size1 * stride), b(size2 * stride);
                        for (size_t j = 0; j < modulus_count; j++)
                        {
                            const uint64_t bound = lazy_operand_bound(moduli[j]);
                            for (size_t k = 0; k < size1; k++)
                            {
                                auto values = kernel_test_operand(n, bound, rng);
                                copy(values.begin(), values.end(), a.data() + k * stride + j * n);
                            }
                            for (size_t k = 0; k < size2; k++)
                            {
                                auto values = kernel_test_operand(n, bound, rng);
                                copy(values.begin(), values.end(), b.data() + k * stride + j * n);
                            }
                        }
                        auto reference = [&](const vector<uint64_t> &rhs) {
                            vector<uint64_t> expected(result_size * stride, 0);
                            for (size_t x = 0; x < size1; x++)
                            {
                                for (size_t y = 0; y < size2; y++)
                                {
                                    for (size_t j = 0; j < modulus_count; j++)
                                    {
                                        for (size_t i = 0; i < n; i++)
                                        {
                                            const size_t offset = j * n + i;
                                            auto &sum = expected[(x + y) * stride + offset];
                                            sum = (sum +
                                                   reference_multiply_mod(
                                                       a[x * stride + offset], rhs[y * stride + offset], moduli[j])) %
                                                  moduli[j].value();
                                        }
                                    }
                                }
                            }
                            return expected;
                        };
                        for (int alias = 0; alias < 4; alias++)
                        {
                            if (alias == 3 && size1 != size2)
                            {
                                continue;
                            }
                            SCOPED_TRACE(
                                testing::Message()
                                << "n=" << n << ", components=" << size1 << 'x' << size2 << ", alias=" << alias);
                            const uint64_t guard = 0xdeadbeefcafebabeULL;
                            vector<uint64_t> left(result_size * stride + 2, guard), right(left), output(left);
                            copy(a.begin(), a.end(), left.begin() + 1);
                            copy(b.begin(), b.end(), right.begin() + 1);
                            const uint64_t *rhs = alias == 3 ? left.data() + 1 : right.data() + 1;
                            uint64_t *result = alias == 1 || alias == 3 ? left.data() + 1
                                               : alias == 2             ? right.data() + 1
                                                                        : output.data() + 1;
                            tensor_product_coeffmod(
                                ConstPolyIter(left.data() + 1, n, modulus_count), size1,
                                ConstPolyIter(rhs, n, modulus_count), size2, modulus_count, moduli.data(),
                                PolyIter(result, n, modulus_count), pool);
                            ASSERT_EQ(
                                reference(alias == 3 ? a : b), vector<uint64_t>(result, result + result_size * stride));
                            for (const auto *buffer : { &left, &right, &output })
                            {
                                ASSERT_EQ(guard, buffer->front());
                                ASSERT_EQ(guard, buffer->back());
                            }
                            if (alias == 0 || alias == 2)
                            {
                                ASSERT_EQ(a, vector<uint64_t>(left.data() + 1, left.data() + 1 + a.size()));
                            }
                            if (alias != 2)
                            {
                                ASSERT_EQ(b, vector<uint64_t>(right.data() + 1, right.data() + 1 + b.size()));
                            }
                        }
                    }
                }
            }
        }

        TEST(PolyArithSmallMod, SquareSize2MatchesReference)
        {
            constexpr size_t n = 257;
            mt19937_64 rng(92311);
            const auto moduli = kernel_test_moduli();
            const size_t stride = n * moduli.size();
            vector<uint64_t> coefficients(3 * stride);
            for (size_t k = 0; k < 2; ++k)
            {
                for (size_t j = 0; j < moduli.size(); ++j)
                {
                    auto values = kernel_test_operand(n, lazy_operand_bound(moduli[j]), rng);
                    copy(values.begin(), values.end(), coefficients.data() + k * stride + j * n);
                }
            }
            const auto input = coefficients;
            square_size2_coeffmod(PolyIter(coefficients.data(), n, moduli.size()), moduli.size(), moduli.data());
            for (size_t j = 0; j < moduli.size(); ++j)
            {
                for (size_t i = 0; i < n; ++i)
                {
                    const size_t k = j * n + i;
                    const uint64_t x = input[k], y = input[stride + k];
                    ASSERT_EQ(reference_multiply_mod(x, x, moduli[j]), coefficients[k]);
                    ASSERT_EQ(2 * reference_multiply_mod(x, y, moduli[j]) % moduli[j].value(), coefficients[stride + k]);
                    ASSERT_EQ(reference_multiply_mod(y, y, moduli[j]), coefficients[2 * stride + k]);
                }
            }
        }

        TEST(PolyArithSmallMod, TensorProductSize2FullWordsAndAliasing)
        {
            mt19937_64 rng(31342);
            for (const Modulus &modulus : kernel_test_moduli())
            {
                const uint64_t p = modulus.value();
                for (size_t n : { size_t(1), size_t(2), size_t(7), size_t(64), size_t(255), size_t(256), size_t(257),
                                  size_t(1001) })
                {
                    auto a0 = kernel_test_operand(n, 0, rng), a1 = kernel_test_operand(n, 0, rng);
                    auto b0 = kernel_test_operand(n, 0, rng), b1 = kernel_test_operand(n, 0, rng);
                    vector<uint64_t> e0(n), e1(n), e2(n), r0(n), r1(n), r2(n);
                    auto reference = [&]() {
                        for (size_t i = 0; i < n; i++)
                        {
                            e0[i] = reference_multiply_mod(a0[i], b0[i], modulus);
                            e2[i] = reference_multiply_mod(a1[i], b1[i], modulus);
                            e1[i] = (reference_multiply_mod(a0[i], b1[i], modulus) +
                                     reference_multiply_mod(a1[i], b0[i], modulus)) %
                                    p;
                        }
                    };
                    reference();
                    tensor_product_size2_coeffmod(
                        a0.data(), a1.data(), b0.data(), b1.data(), n, modulus, r0.data(), r1.data(), r2.data());
                    ASSERT_EQ(e0, r0);
                    ASSERT_EQ(e1, r1);
                    ASSERT_EQ(e2, r2);
                    for (bool alias_rhs : { false, true })
                    {
                        r0 = alias_rhs ? b0 : a0;
                        r1 = alias_rhs ? b1 : a1;
                        tensor_product_size2_coeffmod(
                            alias_rhs ? a0.data() : r0.data(), alias_rhs ? a1.data() : r1.data(),
                            alias_rhs ? r0.data() : b0.data(), alias_rhs ? r1.data() : b1.data(), n, modulus, r0.data(),
                            r1.data(), r2.data());
                        ASSERT_EQ(e0, r0);
                        ASSERT_EQ(e1, r1);
                        ASSERT_EQ(e2, r2);
                    }
                    b0 = a0;
                    b1 = a1;
                    reference();
                    tensor_product_size2_coeffmod(
                        a0.data(), a1.data(), a0.data(), a1.data(), n, modulus, a0.data(), a1.data(), r2.data());
                    ASSERT_EQ(e0, a0);
                    ASSERT_EQ(e1, a1);
                    ASSERT_EQ(e2, r2);
                }
            }
        }

        TEST(PolyArithSmallMod, TensorProductSize2OutputPermutations)
        {
            mt19937_64 rng(31343);
            // Exercise every assignment of three disjoint outputs to four input buffers
            // and three separate buffers.
            constexpr size_t n = 257;
            for (const Modulus &modulus : { Modulus(65537), Modulus((uint64_t(1) << 61) - 1) })
            {
                const auto a0 = kernel_test_operand(n, 0, rng), a1 = kernel_test_operand(n, 0, rng);
                const auto b0 = kernel_test_operand(n, 0, rng), b1 = kernel_test_operand(n, 0, rng);
                vector<uint64_t> e0(n), e1(n), e2(n);
                for (size_t i = 0; i < n; i++)
                {
                    e0[i] = reference_multiply_mod(a0[i], b0[i], modulus);
                    e1[i] = (reference_multiply_mod(a0[i], b1[i], modulus) +
                             reference_multiply_mod(a1[i], b0[i], modulus)) % modulus.value();
                    e2[i] = reference_multiply_mod(a1[i], b1[i], modulus);
                }
                for (size_t i = 0; i < 7; i++)
                {
                    for (size_t j = 0; j < 7; j++)
                    {
                        for (size_t k = 0; k < 7; k++)
                        {
                            if (i == j || i == k || j == k)
                            {
                                continue;
                            }
                            SCOPED_TRACE(testing::Message() << "p=" << modulus.value() << ", outputs=" << i << j << k);
                            const uint64_t guard = 0xdeadbeefcafebabeULL;
                            array<vector<uint64_t>, 7> buffers;
                            for (auto &buffer : buffers)
                            {
                                buffer.assign(n + 2, guard);
                            }
                            copy(a0.begin(), a0.end(), buffers[0].begin() + 1);
                            copy(a1.begin(), a1.end(), buffers[1].begin() + 1);
                            copy(b0.begin(), b0.end(), buffers[2].begin() + 1);
                            copy(b1.begin(), b1.end(), buffers[3].begin() + 1);
                            tensor_product_size2_coeffmod(
                                buffers[0].data() + 1, buffers[1].data() + 1, buffers[2].data() + 1,
                                buffers[3].data() + 1, n, modulus, buffers[i].data() + 1, buffers[j].data() + 1,
                                buffers[k].data() + 1);
                            ASSERT_EQ(e0, vector<uint64_t>(buffers[i].begin() + 1, buffers[i].end() - 1));
                            ASSERT_EQ(e1, vector<uint64_t>(buffers[j].begin() + 1, buffers[j].end() - 1));
                            ASSERT_EQ(e2, vector<uint64_t>(buffers[k].begin() + 1, buffers[k].end() - 1));
                            for (const auto &buffer : buffers)
                            {
                                ASSERT_EQ(guard, buffer.front());
                                ASSERT_EQ(guard, buffer.back());
                            }
                        }
                    }
                }
            }
        }
#endif
    } // namespace util
} // namespace sealtest
