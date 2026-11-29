<?php

namespace App\Http\Controllers;

use App\Category;
use App\Product;
use App\Vendor;
use Illuminate\Http\Response;

/**
 * /sitemap.xml: the public pages search engines may crawl (home, every category, every active
 * product and every vendor storefront). Built from the database on request and cached for an hour.
 */
class SitemapController extends Controller
{
    public function index(): Response
    {
        $xml = cache()->remember('sitemap.xml', 3600, function () {
            $urls = [route('home')];
            foreach (Category::query()->orderBy('name')->get() as $c) $urls[] = route('category.show', $c);
            foreach (Product::where('active', true)->orderByDesc('created_at')->limit(45000)->get() as $p) $urls[] = route('product.show', $p);
            $vendorIds = Product::where('active', true)->distinct()->pluck('user_id');
            foreach (Vendor::whereIn('id', $vendorIds)->get() as $v) $urls[] = route('vendor.show', $v);
            $out = '<?xml version="1.0" encoding="UTF-8"?>' . "\n" . '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' . "\n";
            foreach (array_unique($urls) as $u) $out .= '  <url><loc>' . htmlspecialchars($u, ENT_XML1) . "</loc></url>\n";
            return $out . "</urlset>\n";
        });
        return response($xml, 200, ['Content-Type' => 'application/xml; charset=utf-8']);
    }
}
