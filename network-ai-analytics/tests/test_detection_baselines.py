"""Independent arithmetic checks for the lean rolling-baseline calculation."""
import math
import statistics
import unittest
from backend import anomaly_detection as d
from test_anomaly_detection import points

class BaselineStatisticsTests(unittest.TestCase):
    def test_sample_statistics_and_z_scores_match_independent_reference(self):
        config=d.load_config();config['rolling']['minimum_observations']=3
        rule=config['rules']['cpu_percent'];rule['minimum_absolute_deviation']=1e-9
        for values,value in [([1,2,3],10),([10.1,10.3,10.7,10.2],11),([1e9+i for i in range(20)],1e9+50)]:
            with self.subTest(values=values):
                hit,info=d.rolling_detection(value,points(values),rule,config['rolling'])
                self.assertTrue(math.isclose(info['baseline_mean'],statistics.mean(values),rel_tol=1e-14))
                self.assertTrue(math.isclose(info['baseline_standard_deviation'],statistics.stdev(values),rel_tol=1e-12))
                self.assertTrue(math.isclose(info['z_score'],(value-statistics.mean(values))/statistics.stdev(values),rel_tol=1e-10))
                self.assertEqual(info['baseline_count'],len(values))
    def test_near_constant_warmup_and_overflow_keep_their_availability(self):
        config=d.load_config();config['rolling']['minimum_observations']=3;rule=config['rules']['cpu_percent']
        self.assertEqual(d.rolling_detection(20,points([1,2]),rule,config['rolling'])[1]['availability'],'insufficient_baseline')
        self.assertEqual(d.rolling_detection(20,points([10]*3),rule,config['rolling'])[1]['availability'],'constant_or_near_constant_baseline')
        hit,info=d.rolling_detection(1e308,points([1e308]*3),rule,config['rolling'])
        self.assertIsNone(hit);self.assertEqual(info['availability'],'numerical_limit')
