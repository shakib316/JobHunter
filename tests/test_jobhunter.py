import unittest

from cybersecurity_job_hunter import (
    location_allowed, normalize_salary, search_queries,
    employer_identity_matches, is_known_ats_host, employer_host_matches, employer_search_variants,
)


class LocationEligibilityTests(unittest.TestCase):
    def test_each_requested_city_is_allowed(self):
        for city in ("Hyderabad", "Gurugram", "Gurgaon", "Delhi", "New Delhi", "Noida"):
            with self.subTest(city=city):
                self.assertTrue(location_allowed(city + ", India"))

    def test_multi_location_with_one_requested_city_is_allowed(self):
        self.assertTrue(location_allowed("Hyderabad / Bengaluru / Noida, India"))

    def test_pan_india_location_is_allowed(self):
        self.assertTrue(location_allowed("Pan-India"))

    def test_all_india_in_description_is_allowed(self):
        self.assertTrue(location_allowed("India", "This position is open across India"))

    def test_generic_india_alone_is_not_allowed(self):
        self.assertFalse(location_allowed("India"))

    def test_remote_india_is_allowed(self):
        self.assertTrue(location_allowed("Remote India"))

    def test_remote_in_india_description_is_allowed(self):
        self.assertTrue(location_allowed("Not specified", "Remote in India"))

    def test_remote_restricted_to_bengaluru_is_not_allowed(self):
        self.assertFalse(location_allowed("Remote (Bengaluru)"))

    def test_zero_salary_is_not_disclosed(self):
        self.assertEqual(normalize_salary("0"), "Not disclosed")



class EmployerDiscoveryIntegrityTests(unittest.TestCase):
    def test_all_85_employers_have_one_search_entry(self):
        queries = search_queries()
        names = [name for name, _ in queries]
        self.assertEqual(len(names), 85)
        self.assertEqual(len({name.casefold() for name in names}), 85)

    def test_search_queries_cover_all_employer_categories(self):
        names = {name for name, _ in search_queries()}
        self.assertIn("Palo Alto Networks", names)
        self.assertIn("Deutsche Börse Group", names)
        self.assertIn("Microsoft", names)


    def test_each_employer_has_three_distinct_role_family_queries(self):
        for employer, _ in search_queries():
            variants = employer_search_variants(employer)
            with self.subTest(employer=employer):
                self.assertEqual(len(variants), 3)
                self.assertEqual(len(set(variants)), 3)
                self.assertTrue(any("SIEM" in q or "SOAR" in q for q in variants))
                self.assertTrue(any("IAM" in q or "cloud security" in q for q in variants))

    def test_audit_employers_are_in_configured_85(self):
        names = {name for name, _ in search_queries()}
        for employer in ("Synchrony", "HSBC", "Wells Fargo"):
            self.assertIn(employer, names)

    def test_legal_employer_names_match_tracked_company(self):
        self.assertTrue(employer_identity_matches("S&P Global Inc.", "S&P Global"))
        self.assertTrue(employer_identity_matches("Microsoft Corporation", "Microsoft Security"))
        self.assertTrue(employer_identity_matches("Google LLC", "Google Cloud Security"))

    def test_unrelated_employer_does_not_match(self):
        self.assertFalse(employer_identity_matches("Acme Security Ltd", "S&P Global"))

    def test_known_ats_hosts_are_recognized(self):
        self.assertTrue(is_known_ats_host("company.myworkdayjobs.com"))
        self.assertTrue(is_known_ats_host("boards.greenhouse.io"))
        self.assertFalse(is_known_ats_host("himalayas.app"))

    def test_official_employer_domains_match_structured_company(self):
        self.assertTrue(employer_host_matches("careers.microsoft.com", "Microsoft Corporation"))
        self.assertTrue(employer_host_matches("careers.spglobal.com", "S&P Global Inc."))
        self.assertFalse(employer_host_matches("himalayas.app", "Microsoft Corporation"))

if __name__ == "__main__":
    unittest.main()
